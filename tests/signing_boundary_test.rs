use soroban_authscope::{policy::Policy, SigningGate, SigningGateError, XdrAuthDecoder};
use stellar_xdr::{
    HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Memo, MuxedAccount, Operation,
    OperationBody, Preconditions, ScAddress, ScSymbol, SequenceNumber, SorobanAuthorizationEntry,
    Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
};

const ENTRY_B64: &str = include_str!("../examples/flagship/router-swap.xdr.b64");
const BAD_ENTRY_B64: &str = include_str!("../examples/flagship/wrong-recipient.xdr.b64");
const POLICY_JSON: &str = include_str!("../examples/flagship/policy.json");

fn wrap_envelope(seq: i64, entries: Vec<SorobanAuthorizationEntry>) -> TransactionEnvelope {
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([7; 32])),
            fee: 100,
            seq_num: SequenceNumber(seq),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(InvokeContractArgs {
                        contract_address: ScAddress::Contract(stellar_xdr::ContractId(
                            stellar_xdr::Hash([2; 32]),
                        )),
                        function_name: ScSymbol("route_swap".try_into().unwrap()),
                        args: Default::default(),
                    }),
                    auth: entries.try_into().unwrap(),
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: Default::default(),
    })
}

/// Simulates a wallet's signing boundary: refuses to sign unless the exact canonical XDR bytes
/// match the SHA-256 digest returned by AuthScope's pre-signing policy gate.
fn simulated_wallet_sign(
    policy: &Policy,
    checked_entry_b64: &str,
    bytes_handed_to_signer: &[u8],
) -> Result<String, SigningGateError> {
    let bound = SigningGate::evaluate_entry_base64(checked_entry_b64, policy)?;
    bound.verify_signing_bytes(bytes_handed_to_signer)?;
    Ok(format!("signed:{}", bound.entry_xdr_sha256))
}

#[test]
fn signing_boundary_succeeds_only_for_exact_checked_bytes_and_fails_closed_on_swap() {
    let policy = Policy::from_json(POLICY_JSON).unwrap();
    let bound = SigningGate::evaluate_entry_base64(ENTRY_B64, &policy).unwrap();

    // 1. Exact canonical bytes succeed
    let receipt = simulated_wallet_sign(&policy, ENTRY_B64, &bound.canonical_xdr_bytes).unwrap();
    assert!(receipt.starts_with("signed:"));

    // 2. Equivalent base64 with whitespace matches the exact same canonical digest
    let padded = format!("\n  {}\t\n", ENTRY_B64.trim());
    assert!(bound.verify_signing_base64(&padded).is_ok());

    // 3. Swapping in the wrong-recipient entry at the signing boundary fails closed
    let bad_entry = XdrAuthDecoder::decode_entry_base64(BAD_ENTRY_B64).unwrap();
    let bad_bytes = XdrAuthDecoder::encode_entry_bytes(&bad_entry).unwrap();
    let err = simulated_wallet_sign(&policy, ENTRY_B64, &bad_bytes).unwrap_err();
    assert!(matches!(err, SigningGateError::DigestMismatch { .. }));

    // 4. Flipping a single byte in the signing payload fails closed
    let mut mutated = bound.canonical_xdr_bytes.clone();
    let last = mutated.len() - 1;
    mutated[last] ^= 0x01;
    let err = bound.verify_signing_bytes(&mutated).unwrap_err();
    assert!(matches!(err, SigningGateError::DigestMismatch { .. }));

    // 5. Rejected entry never produces a BoundEntryDecision
    let rejected = SigningGate::evaluate_entry_base64(BAD_ENTRY_B64, &policy).unwrap_err();
    assert!(matches!(
        rejected,
        SigningGateError::PolicyRejected { finding_count: 3 }
    ));
}

#[test]
fn envelope_signing_boundary_prevents_parent_transaction_and_slot_confusion() {
    let policy = Policy::from_json(POLICY_JSON).unwrap();
    let good = XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap();

    // Two envelopes with identical auth entries but different sequence numbers
    let env_a = wrap_envelope(100, vec![good.clone()]);
    let env_b = wrap_envelope(101, vec![good]);
    let b64_a = XdrAuthDecoder::encode_envelope_base64(&env_a).unwrap();

    let bound_a = SigningGate::evaluate_envelope_base64(&b64_a, &policy, false).unwrap();
    let bytes_b = XdrAuthDecoder::encode_envelope_bytes(&env_b).unwrap();

    // Exact envelope A passes; substituting envelope B fails closed even though auth entries match
    assert!(bound_a
        .verify_signing_bytes(&bound_a.canonical_xdr_bytes)
        .is_ok());
    assert!(matches!(
        bound_a.verify_signing_bytes(&bytes_b),
        Err(SigningGateError::DigestMismatch { .. })
    ));

    // Entry slot (0, 0) matches ENTRY_B64, rejects BAD_ENTRY_B64, and rejects missing slot (0, 1)
    assert!(bound_a.verify_entry_at(0, 0, ENTRY_B64).is_ok());
    assert!(matches!(
        bound_a.verify_entry_at(0, 0, BAD_ENTRY_B64),
        Err(SigningGateError::DigestMismatch { .. })
    ));
    assert!(matches!(
        bound_a.verify_entry_at(0, 1, ENTRY_B64),
        Err(SigningGateError::EnvelopeRejected {
            status: "missing_bound_entry_slot"
        })
    ));
}
