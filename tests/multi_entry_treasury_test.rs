use std::process::Command;

use serde_json::Value;
use soroban_authscope::{policy::Policy, SigningGate, SigningGateError, XdrAuthDecoder};

const VALID_TX_PATH: &str = "examples/multi-entry-treasury/valid-feebump-tx.xdr.b64";
const OVERCAP_TX_PATH: &str = "examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64";
const POLICY_PATH: &str = "examples/multi-entry-treasury/policy.json";

const VALID_TX_B64: &str =
    include_str!("../examples/multi-entry-treasury/valid-feebump-tx.xdr.b64");
const OVERCAP_TX_B64: &str =
    include_str!("../examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64");
const POLICY_JSON: &str = include_str!("../examples/multi-entry-treasury/policy.json");

fn run_cli(args: &[&str], expected_code: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-authscope"))
        .args(args)
        .output()
        .unwrap();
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
fn multi_entry_feebump_treasury_passes_valid_and_pinpoints_op1_overcap_violation() {
    // 1. Inspect extracts all 3 entries across 2 operations inside TxFeeBump
    let inspected = run_cli(&["inspect-tx", VALID_TX_PATH], 0);
    assert_eq!(inspected["status"], "decoded");
    assert_eq!(inspected["envelope"]["envelope_kind"], "tx_fee_bump");
    assert_eq!(inspected["envelope"]["fee_bump"], true);
    assert_eq!(inspected["envelope"]["operation_count"], 2);
    let entries = inspected["envelope"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(
        (
            entries[0]["operation_index"].as_u64(),
            entries[0]["entry_index"].as_u64()
        ),
        (Some(0), Some(0))
    );
    assert_eq!(
        (
            entries[1]["operation_index"].as_u64(),
            entries[1]["entry_index"].as_u64()
        ),
        (Some(0), Some(1))
    );
    assert_eq!(
        (
            entries[2]["operation_index"].as_u64(),
            entries[2]["entry_index"].as_u64()
        ),
        (Some(1), Some(0))
    );

    // 2. Valid TxFeeBump passes policy (exit 0)
    let passed = run_cli(&["check-tx", VALID_TX_PATH, "--policy", POLICY_PATH], 0);
    assert_eq!(passed["status"], "policy_pass");
    assert_eq!(passed["envelope"]["entry_count"], 3);
    assert_eq!(
        passed["envelope"]["envelope_xdr_sha256"],
        inspected["envelope"]["envelope_xdr_sha256"]
    );

    // 3. Over-cap TxFeeBump fails policy (exit 2), passing (0,0) & (0,1) and failing (1,0)
    let failed = run_cli(&["check-tx", OVERCAP_TX_PATH, "--policy", POLICY_PATH], 2);
    assert_eq!(failed["status"], "policy_fail");
    let eval_entries = failed["envelope"]["entries"].as_array().unwrap();
    assert_eq!(eval_entries[0]["status"], "policy_pass");
    assert_eq!(eval_entries[1]["status"], "policy_pass");
    assert_eq!(eval_entries[2]["operation_index"], 1);
    assert_eq!(eval_entries[2]["entry_index"], 0);
    assert_eq!(eval_entries[2]["status"], "policy_fail");
    assert_eq!(
        eval_entries[2]["findings"][0]["rule_id"],
        "root_amount_cap_500_usdc"
    );

    // 4. SigningGate binds the valid TxFeeBump and rejects the over-cap envelope + swapped bytes
    let policy = Policy::from_json(POLICY_JSON).unwrap();
    let bound = SigningGate::evaluate_envelope_base64(VALID_TX_B64, &policy, false).unwrap();
    assert_eq!(bound.entries.len(), 3);
    assert!(bound
        .verify_signing_bytes(&bound.canonical_xdr_bytes)
        .is_ok());

    let overcap_env = XdrAuthDecoder::decode_envelope_base64(OVERCAP_TX_B64).unwrap();
    let overcap_bytes = XdrAuthDecoder::encode_envelope_bytes(&overcap_env).unwrap();
    assert!(matches!(
        bound.verify_signing_bytes(&overcap_bytes),
        Err(SigningGateError::DigestMismatch { .. })
    ));
    assert!(matches!(
        SigningGate::evaluate_envelope_base64(OVERCAP_TX_B64, &policy, false),
        Err(SigningGateError::EnvelopeRejected {
            status: "policy_fail"
        })
    ));
}
