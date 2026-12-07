use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use soroban_authscope::{policy::Policy, XdrAuthDecoder};
use stellar_xdr::{
    HostFunction, Int128Parts, InvokeContractArgs, InvokeHostFunctionOp, Memo, MuxedAccount,
    Operation, OperationBody, Preconditions, ScAddress, ScSymbol, ScVal, SequenceNumber,
    SorobanAuthorizedFunction, Transaction, TransactionEnvelope, TransactionExt,
    TransactionV1Envelope, Uint256,
};

const TESTNET_ENTRY_B64: &str = include_str!("../examples/testnet-rpc/xlm-sac-transfer.xdr.b64");
const TESTNET_POLICY_JSON: &str = include_str!("../examples/testnet-rpc/policy.json");
const TESTNET_POLICY_PATH: &str = "examples/testnet-rpc/policy.json";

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
fn real_testnet_rpc_xlm_sac_transfer_decodes_passes_and_rejects_over_cap_mutation() {
    let entry = XdrAuthDecoder::decode_entry_base64(TESTNET_ENTRY_B64).unwrap();
    let policy = Policy::from_json(TESTNET_POLICY_JSON).unwrap();

    // 1. Live Testnet RPC simulation entry passes spend-cap policy (10_000_000 stroops = 1 XLM)
    assert!(policy.evaluate(&entry).unwrap().is_empty());

    let cli_pass = run_cli(
        &[
            "check",
            "examples/testnet-rpc/xlm-sac-transfer.xdr.b64",
            "--policy",
            TESTNET_POLICY_PATH,
        ],
        None,
        0,
    );
    assert_eq!(cli_pass["status"], "policy_pass");
    assert_eq!(
        cli_pass["entry_xdr_sha256"].as_str().unwrap(),
        XdrAuthDecoder::entry_sha256_hex(&entry).unwrap()
    );

    // 2. Mutating amount by +1 stroop (10_000_001) fails max_one_xlm arg_bounds rule (exit 2)
    let mut over_cap = entry.clone();
    if let SorobanAuthorizedFunction::ContractFn(call) = &mut over_cap.root_invocation.function {
        let mut args = call.args.to_vec();
        args[2] = ScVal::I128(Int128Parts {
            hi: 0,
            lo: 10_000_001,
        });
        call.args = args.try_into().unwrap();
    } else {
        panic!("expected ContractFn in Testnet SAC fixture");
    }
    let over_cap_b64 = XdrAuthDecoder::encode_entry_base64(&over_cap).unwrap();
    let cli_fail = run_cli(
        &["check", "-", "--policy", TESTNET_POLICY_PATH],
        Some(&over_cap_b64),
        2,
    );
    assert_eq!(cli_fail["status"], "policy_fail");
    assert_eq!(cli_fail["findings"][0]["rule_id"], "max_one_xlm");
    assert!(cli_fail["findings"][0]["message"]
        .as_str()
        .unwrap()
        .contains("exceeds maximum 10000000"));

    // 3. Envelope wrapping the real Testnet RPC auth entry passes check-tx
    let SorobanAuthorizedFunction::ContractFn(call) = &entry.root_invocation.function else {
        unreachable!();
    };
    let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([5; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(InvokeContractArgs {
                        contract_address: call.contract_address.clone(),
                        function_name: ScSymbol("transfer".try_into().unwrap()),
                        args: call.args.clone(),
                    }),
                    auth: vec![entry.clone()].try_into().unwrap(),
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: Default::default(),
    });
    let tx_b64 = XdrAuthDecoder::encode_envelope_base64(&envelope).unwrap();
    let tx_pass = run_cli(
        &["check-tx", "-", "--policy", TESTNET_POLICY_PATH],
        Some(&tx_b64),
        0,
    );
    assert_eq!(tx_pass["status"], "policy_pass");
    assert_eq!(tx_pass["envelope"]["entry_count"], 1);
    assert!(matches!(call.contract_address, ScAddress::Contract(_)));
}
