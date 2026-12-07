use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use soroban_authscope::{EnvelopeAuthSet, XdrAuthDecoder};
use stellar_xdr::{
    AccountId, Asset, FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
    FeeBumpTransactionInnerTx, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Memo,
    MuxedAccount, Operation, OperationBody, PaymentOp, Preconditions, PublicKey, ScAddress,
    ScSymbol, SequenceNumber, SorobanAuthorizationEntry, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV0, TransactionV0Envelope, TransactionV1Envelope, Uint256,
};

const ENTRY_B64: &str = include_str!("../examples/flagship/router-swap.xdr.b64");
const BAD_ENTRY_B64: &str = include_str!("../examples/flagship/wrong-recipient.xdr.b64");
const POLICY_PATH: &str = "examples/flagship/policy.json";

fn dummy_source_account() -> MuxedAccount {
    MuxedAccount::Ed25519(Uint256([1; 32]))
}

fn invoke_op(auth: Vec<SorobanAuthorizationEntry>) -> Operation {
    Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(
                    [2; 32],
                ))),
                function_name: ScSymbol("route_swap".try_into().unwrap()),
                args: Default::default(),
            }),
            auth: auth.try_into().unwrap(),
        }),
    }
}

fn payment_op() -> Operation {
    Operation {
        source_account: None,
        body: OperationBody::Payment(PaymentOp {
            destination: MuxedAccount::Ed25519(Uint256([9; 32])),
            asset: Asset::Native,
            amount: 1_000_000,
        }),
    }
}

fn tx_v1_envelope(operations: Vec<Operation>) -> TransactionEnvelope {
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: dummy_source_account(),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: operations.try_into().unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: Default::default(),
    })
}

fn fee_bump_envelope(operations: Vec<Operation>) -> TransactionEnvelope {
    let TransactionEnvelope::Tx(inner) = tx_v1_envelope(operations) else {
        unreachable!();
    };
    TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
        tx: FeeBumpTransaction {
            fee_source: MuxedAccount::Ed25519(Uint256([3; 32])),
            fee: 1000,
            inner_tx: FeeBumpTransactionInnerTx::Tx(inner),
            ext: FeeBumpTransactionExt::V0,
        },
        signatures: Default::default(),
    })
}

fn run_cli(args: &[&str], stdin: Option<&str>, expected_code: i32) -> Value {
    let mut process = Command::new(env!("CARGO_BIN_EXE_soroban-authscope"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = stdin {
        process
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    let output = process.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected_code),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn entry_digest_is_stable_across_base64_whitespace_and_changes_on_mutation() {
    let good_clean = run_cli(&["inspect", "-"], Some(ENTRY_B64.trim()), 0);
    let padded = format!("  \n{}\n  ", ENTRY_B64.trim());
    let good_padded = run_cli(&["inspect", "-"], Some(&padded), 0);
    let bad = run_cli(&["inspect", "-"], Some(BAD_ENTRY_B64.trim()), 0);

    let good_hash = good_clean["entry_xdr_sha256"].as_str().unwrap();
    assert_eq!(good_hash.len(), 64);
    assert_eq!(good_hash, good_padded["entry_xdr_sha256"].as_str().unwrap());
    assert_ne!(good_hash, bad["entry_xdr_sha256"].as_str().unwrap());

    let checked = run_cli(
        &["check", "-", "--policy", POLICY_PATH],
        Some(ENTRY_B64.trim()),
        0,
    );
    assert_eq!(checked["entry_xdr_sha256"].as_str().unwrap(), good_hash);
}

#[test]
fn tx_v1_and_fee_bump_envelopes_extract_and_check_complete_auth_set() {
    let good = XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap();
    let bad = XdrAuthDecoder::decode_entry_base64(BAD_ENTRY_B64).unwrap();

    // 1. Clean TxV1 envelope passes
    let env_v1 = tx_v1_envelope(vec![invoke_op(vec![good.clone()])]);
    let b64_v1 = XdrAuthDecoder::encode_envelope_base64(&env_v1).unwrap();
    let inspected = run_cli(&["inspect-tx", "-"], Some(&b64_v1), 0);
    assert_eq!(inspected["status"], "decoded");
    assert_eq!(inspected["envelope"]["envelope_kind"], "tx_v1");
    assert_eq!(inspected["envelope"]["fee_bump"], false);
    assert_eq!(
        inspected["envelope"]["entries"].as_array().unwrap().len(),
        1
    );
    assert_eq!(inspected["envelope"]["entries"][0]["operation_index"], 0);
    assert_eq!(inspected["envelope"]["entries"][0]["entry_index"], 0);

    let checked = run_cli(
        &["check-tx", "-", "--policy", POLICY_PATH],
        Some(&b64_v1),
        0,
    );
    assert_eq!(checked["status"], "policy_pass");
    assert_eq!(checked["envelope"]["entry_count"], 1);
    assert_eq!(
        checked["envelope"]["envelope_xdr_sha256"],
        inspected["envelope"]["envelope_xdr_sha256"]
    );

    // 2. FeeBump wrapping the same TxV1 unwraps cleanly and passes
    let env_fb = fee_bump_envelope(vec![invoke_op(vec![good.clone()])]);
    let b64_fb = XdrAuthDecoder::encode_envelope_base64(&env_fb).unwrap();
    let fb_checked = run_cli(
        &["check-tx", "-", "--policy", POLICY_PATH],
        Some(&b64_fb),
        0,
    );
    assert_eq!(fb_checked["status"], "policy_pass");
    assert_eq!(fb_checked["envelope"]["envelope_kind"], "tx_fee_bump");
    assert_eq!(fb_checked["envelope"]["fee_bump"], true);

    // 3. Multi-entry auth set where entry 1 fails -> overall policy_fail (exit 2)
    let mixed = tx_v1_envelope(vec![invoke_op(vec![good, bad])]);
    let b64_mixed = XdrAuthDecoder::encode_envelope_base64(&mixed).unwrap();
    let mixed_report = run_cli(
        &["check-tx", "-", "--policy", POLICY_PATH],
        Some(&b64_mixed),
        2,
    );
    assert_eq!(mixed_report["status"], "policy_fail");
    assert_eq!(
        mixed_report["envelope"]["entries"][0]["status"],
        "policy_pass"
    );
    assert_eq!(
        mixed_report["envelope"]["entries"][1]["status"],
        "policy_fail"
    );
    assert_eq!(mixed_report["envelope"]["entries"][1]["entry_index"], 1);
}

#[test]
fn non_soroban_op_smuggling_empty_auth_set_and_tx_v0_are_rejected() {
    let good = XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap();

    // Smuggled classic Payment op alongside clean Soroban op fails by default
    let smuggled = tx_v1_envelope(vec![invoke_op(vec![good.clone()]), payment_op()]);
    let b64_smuggled = XdrAuthDecoder::encode_envelope_base64(&smuggled).unwrap();
    let blocked = run_cli(
        &["check-tx", "-", "--policy", POLICY_PATH],
        Some(&b64_smuggled),
        2,
    );
    assert_eq!(blocked["status"], "unexpected_non_soroban_operations");
    assert_eq!(
        blocked["envelope"]["non_soroban_operation_indices"],
        serde_json::json!([1])
    );

    // Explicit --allow-non-soroban permits evaluating the Soroban auth set while still reporting non-Soroban indices
    let allowed = run_cli(
        &[
            "check-tx",
            "-",
            "--policy",
            POLICY_PATH,
            "--allow-non-soroban",
        ],
        Some(&b64_smuggled),
        0,
    );
    assert_eq!(allowed["status"], "policy_pass");
    assert_eq!(
        allowed["envelope"]["non_soroban_operation_indices"],
        serde_json::json!([1])
    );

    // Empty auth set fails with exit 1
    let empty_auth = tx_v1_envelope(vec![invoke_op(vec![])]);
    let b64_empty = XdrAuthDecoder::encode_envelope_base64(&empty_auth).unwrap();
    let empty_report = run_cli(
        &["check-tx", "-", "--policy", POLICY_PATH],
        Some(&b64_empty),
        1,
    );
    assert_eq!(empty_report["status"], "empty_auth_set");

    // TxV0 envelope is rejected as unsupported_envelope (exit 1)
    let tx_v0 = TransactionEnvelope::TxV0(TransactionV0Envelope {
        tx: TransactionV0 {
            source_account_ed25519: Uint256([1; 32]),
            fee: 100,
            seq_num: SequenceNumber(1),
            time_bounds: None,
            memo: Memo::None,
            operations: vec![].try_into().unwrap(),
            ext: stellar_xdr::TransactionV0Ext::V0,
        },
        signatures: Default::default(),
    });
    assert!(EnvelopeAuthSet::extract(&tx_v0).is_err());
    let b64_v0 = XdrAuthDecoder::encode_envelope_base64(&tx_v0).unwrap();
    let v0_report = run_cli(
        &["check-tx", "-", "--policy", POLICY_PATH],
        Some(&b64_v0),
        1,
    );
    assert_eq!(v0_report["status"], "unsupported_envelope");

    // Keep AccountId/PublicKey unused-import free by confirming source account address type if needed
    let _ = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([1; 32])));
}

#[test]
fn multi_operation_envelope_preserves_exact_operation_and_entry_indices() {
    let good = XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap();
    let bad = XdrAuthDecoder::decode_entry_base64(BAD_ENTRY_B64).unwrap();

    // Op 0 has 2 passing entries; Op 1 has 1 failing entry.
    let multi_op = tx_v1_envelope(vec![
        invoke_op(vec![good.clone(), good.clone()]),
        invoke_op(vec![bad]),
    ]);
    let b64 = XdrAuthDecoder::encode_envelope_base64(&multi_op).unwrap();

    let inspected = run_cli(&["inspect-tx", "-"], Some(&b64), 0);
    assert_eq!(inspected["envelope"]["operation_count"], 2);
    assert_eq!(
        inspected["envelope"]["soroban_operation_indices"],
        serde_json::json!([0, 1])
    );
    let entries = inspected["envelope"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["operation_index"], 0);
    assert_eq!(entries[0]["entry_index"], 0);
    assert_eq!(entries[1]["operation_index"], 0);
    assert_eq!(entries[1]["entry_index"], 1);
    assert_eq!(entries[2]["operation_index"], 1);
    assert_eq!(entries[2]["entry_index"], 0);

    let checked = run_cli(&["check-tx", "-", "--policy", POLICY_PATH], Some(&b64), 2);
    assert_eq!(checked["status"], "policy_fail");
    let eval_entries = checked["envelope"]["entries"].as_array().unwrap();
    assert_eq!(eval_entries[0]["status"], "policy_pass");
    assert_eq!(eval_entries[1]["status"], "policy_pass");
    assert_eq!(eval_entries[2]["operation_index"], 1);
    assert_eq!(eval_entries[2]["entry_index"], 0);
    assert_eq!(eval_entries[2]["status"], "policy_fail");
}

#[test]
fn unsupported_entry_in_multi_entry_envelope_and_malformed_envelopes_fail_closed() {
    let good = XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap();
    let mut unsupported = good.clone();
    unsupported.root_invocation.function =
        stellar_xdr::SorobanAuthorizedFunction::CreateContractV2HostFn(Default::default());

    let mixed_unsupported = tx_v1_envelope(vec![invoke_op(vec![good, unsupported])]);
    let b64 = XdrAuthDecoder::encode_envelope_base64(&mixed_unsupported).unwrap();
    let report = run_cli(&["check-tx", "-", "--policy", POLICY_PATH], Some(&b64), 1);
    assert_eq!(report["status"], "unsupported_policy_input");
    assert_eq!(report["envelope"]["entries"][0]["status"], "policy_pass");
    assert_eq!(
        report["envelope"]["entries"][1]["status"],
        "unsupported_policy_input"
    );

    // Malformed, empty, and oversized envelopes cannot pass
    for (payload, expected_status) in [
        ("not-valid-base64!!!", "invalid_or_unsupported_xdr"),
        ("AAAAAg==", "invalid_or_unsupported_xdr"),
        ("", "empty_input"),
        (&"A".repeat(256 * 1024 + 1), "input_error"),
    ] {
        let out = run_cli(
            &["check-tx", "-", "--policy", POLICY_PATH],
            Some(payload),
            1,
        );
        assert_eq!(out["status"], expected_status);
    }
}
