//! Generated adversarial inputs at the Protocol 30 policy and signing boundary.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use proptest::prelude::*;
use serde_json::{json, Value};
use soroban_authscope::{policy::Policy, SigningGate, SigningGateError, XdrAuthDecoder};
use stellar_xdr::{
    AccountId, ContractId, FeeBumpTransactionInnerTx, Hash, Int128Parts, InvokeContractArgs,
    MuxedContract, PublicKey, ScAddress, ScSymbol, ScVal, SorobanAddressCredentials,
    SorobanAddressCredentialsWithDelegates, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, SorobanDelegateSignature, TransactionEnvelope,
    Uint256,
};

fn contract(bytes: [u8; 32]) -> ContractId {
    ContractId(Hash(bytes))
}

fn account(bytes: [u8; 32]) -> ScAddress {
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(bytes))))
}

fn muxed(bytes: [u8; 32], id: u64) -> ScAddress {
    ScAddress::MuxedContract(MuxedContract {
        contract_id: contract(bytes),
        id,
    })
}

fn i128_val(value: i128) -> ScVal {
    ScVal::I128(Int128Parts {
        hi: (value >> 64) as i64,
        lo: value as u64,
    })
}

fn entry(target: ScAddress, args: Vec<ScVal>) -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: target,
                function_name: ScSymbol("transfer".try_into().unwrap()),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: Default::default(),
        },
    }
}

fn policy(rules: Value) -> Policy {
    Policy::from_json(&json!({"schema_version": 1, "rules": rules}).to_string()).unwrap()
}

fn delegate(address: ScAddress, nested: Vec<SorobanDelegateSignature>) -> SorobanDelegateSignature {
    SorobanDelegateSignature {
        address,
        signature: ScVal::Void,
        nested_delegates: nested.try_into().unwrap(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn cap84_muxed_ids_round_trip_and_unlisted_ids_fail_closed(
        bytes in any::<[u8;32]>(), id in any::<u64>(), flip in 0u32..64, amount in any::<i128>(),
    ) {
        let base = ScAddress::Contract(contract(bytes)).to_string();
        let target = muxed(bytes, id);
        let policy = policy(json!([
            {"id":"mux", "condition":{"type":"muxed_contracts", "targets":[{"contract":base,"id":id}]}},
            {"id":"call", "condition":{"type":"allow_functions", "calls":[{"contract":base,"function":"transfer"}]}}
        ]));
        let original = entry(target, vec![i128_val(amount)]);
        let encoded = XdrAuthDecoder::encode_entry_base64(&original).unwrap();
        prop_assert_eq!(XdrAuthDecoder::decode_entry_base64(&encoded).unwrap(), original.clone());
        let approved = SigningGate::evaluate_entry_base64(&encoded, &policy).unwrap();
        let changed = entry(muxed(bytes, id ^ (1u64 << flip)), vec![i128_val(amount)]);
        let changed_b64 = XdrAuthDecoder::encode_entry_base64(&changed).unwrap();
        prop_assert!(matches!(SigningGate::evaluate_entry_base64(&changed_b64, &policy), Err(SigningGateError::Unsupported(_))));
        prop_assert!(approved.verify_signing_base64(&changed_b64).is_err());
    }

    #[test]
    fn signed_i128_bounds_match_integer_order_and_reject_other_widths(a in any::<i128>(), b in any::<i128>(), value in any::<i128>()) {
        let (min,max) = (a.min(b), a.max(b));
        let policy = policy(json!([{"id":"bounds", "condition":{"type":"arg_bounds", "path":[], "arg_index":0, "value_type":"i128", "min":min.to_string(), "max":max.to_string()}}]));
        let address = ScAddress::Contract(contract([7;32]));
        let checked = entry(address.clone(), vec![i128_val(value)]);
        let approved = SigningGate::evaluate_entry_base64(&XdrAuthDecoder::encode_entry_base64(&checked).unwrap(), &policy);
        prop_assert_eq!(approved.is_ok(), (min..=max).contains(&value));
        let wrong_width = entry(address, vec![ScVal::I64(value as i64)]);
        prop_assert!(SigningGate::evaluate_entry_base64(&XdrAuthDecoder::encode_entry_base64(&wrong_width).unwrap(), &policy).is_err());
    }

    #[test]
    fn cap71_nested_delegate_substitution_is_rejected(parent in any::<[u8;32]>(), child in any::<[u8;32]>(), signer in any::<[u8;32]>(), nonce in any::<i64>()) {
        let signer = account(signer);
        let parent = account(parent);
        let child_addr = account(child);
        let policy = policy(json!([{"id":"credentials", "condition":{"type":"credential", "kind":"address_with_delegates", "address":signer.to_string(), "delegates":[{"address":parent.to_string(),"nested_delegates":[{"address":child_addr.to_string()}]}]}}]));
        let mut original = entry(ScAddress::Contract(contract([9;32])), vec![]);
        original.credentials = SorobanCredentials::AddressWithDelegates(SorobanAddressCredentialsWithDelegates {
            address_credentials: SorobanAddressCredentials {address: signer, nonce, signature_expiration_ledger: 100, signature: ScVal::Void},
            delegates: vec![delegate(parent.clone(), vec![delegate(child_addr, vec![])])].try_into().unwrap(),
        });
        let encoded = XdrAuthDecoder::encode_entry_base64(&original).unwrap();
        let approved = SigningGate::evaluate_entry_base64(&encoded, &policy).unwrap();
        let mut changed = original;
        let SorobanCredentials::AddressWithDelegates(credentials) = &mut changed.credentials else { unreachable!() };
        let mut mutated = child;
        mutated[0] ^= 1;
        credentials.delegates = vec![delegate(parent, vec![delegate(account(mutated), vec![])])].try_into().unwrap();
        let changed_b64 = XdrAuthDecoder::encode_entry_base64(&changed).unwrap();
        prop_assert!(matches!(SigningGate::evaluate_entry_base64(&changed_b64, &policy), Err(SigningGateError::PolicyRejected { .. })), "substituted nested delegate must be rejected");
        prop_assert!(approved.verify_signing_base64(&changed_b64).is_err());
    }

    #[test]
    fn truncated_or_extended_xdr_never_produces_a_signing_decision(cut in any::<usize>(), extension in prop::collection::vec(any::<u8>(), 1..32)) {
        let original = entry(ScAddress::Contract(contract([1;32])), vec![i128_val(7)]);
        let bytes = XdrAuthDecoder::encode_entry_bytes(&original).unwrap();
        let policy = policy(json!([{"id":"depth", "condition":{"type":"max_depth", "depth":0}}]));
        let truncated = STANDARD.encode(&bytes[..cut % bytes.len()]);
        let mut extended = bytes;
        extended.extend(extension);
        for invalid in [truncated, STANDARD.encode(extended)] {
            prop_assert!(XdrAuthDecoder::decode_entry_base64(&invalid).is_err());
            prop_assert!(SigningGate::evaluate_entry_base64(&invalid, &policy).is_err());
        }
    }

    #[test]
    fn fee_bump_sequence_mutation_invalidates_exact_parent_digest(offset in 1i64..1_000_000) {
        let raw = include_str!("../examples/multi-entry-treasury/valid-feebump-tx.xdr.b64");
        let policy = Policy::from_json(include_str!("../examples/multi-entry-treasury/policy.json")).unwrap();
        let approved = SigningGate::evaluate_envelope_base64(raw, &policy, false).unwrap();
        let mut changed = approved.envelope.clone();
        let TransactionEnvelope::TxFeeBump(fee_bump) = &mut changed else { unreachable!() };
        let FeeBumpTransactionInnerTx::Tx(inner) = &mut fee_bump.tx.inner_tx;
        inner.tx.seq_num.0 += offset;
        let changed = XdrAuthDecoder::encode_envelope_bytes(&changed).unwrap();
        prop_assert!(approved.verify_signing_bytes(&changed).is_err());
    }
}
