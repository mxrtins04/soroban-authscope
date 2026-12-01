use soroban_authscope::XdrAuthDecoder;
use std::process::Command;
use stellar_xdr::{
    ContractId, Hash, InvokeContractArgs, ScAddress, ScSymbol, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, StringM, VecM,
};

fn build_sample_nested_xdr_base64() -> String {
    let inner = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([2u8; 32]))),
            function_name: ScSymbol(StringM::try_from("transfer").unwrap()),
            args: VecM::default(),
        }),
        sub_invocations: VecM::default(),
    };
    let root = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
            function_name: ScSymbol(StringM::try_from("swap").unwrap()),
            args: VecM::default(),
        }),
        sub_invocations: VecM::try_from(vec![inner]).unwrap(),
    };
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: root,
    };
    XdrAuthDecoder::encode_entry_base64(&entry).unwrap()
}

#[test]
fn cli_xdr_subcommand_passes_within_depth_and_fails_on_depth_exceeded() {
    let bin = env!("CARGO_BIN_EXE_soroban-authscope");
    let b64 = build_sample_nested_xdr_base64();

    let ok_out = Command::new(bin)
        .args(["xdr", &b64, "--max-depth", "2", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(json["total_nodes_scanned"], 2);

    let fail_out = Command::new(bin)
        .args(["xdr", &b64, "--max-depth", "0", "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(2));
    let sarif: serde_json::Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
}

#[test]
fn cli_host_capture_runs_real_router_vault_and_enforces_max_depth() {
    let bin = env!("CARGO_BIN_EXE_soroban-authscope");

    let ok_out = Command::new(bin)
        .args(["host-capture", "--max-depth", "2", "--format", "markdown"])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let md = String::from_utf8(ok_out.stdout).unwrap();
    assert!(md.contains("# Soroban AuthScope Audit Report"));
    assert!(md.contains("VERIFIED SECURE"));

    let fail_out = Command::new(bin)
        .args(["host-capture", "--max-depth", "0", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(2));
}

#[test]
fn cli_deny_function_policy_catches_nested_calls_and_writes_out_file() {
    let bin = env!("CARGO_BIN_EXE_soroban-authscope");
    let b64 = build_sample_nested_xdr_base64();
    let out_file = std::env::temp_dir().join("soroban_authscope_denied.json");
    let _ = std::fs::remove_file(&out_file);

    // Nested `transfer` inside XDR tree must be caught by --deny-function transfer
    let xdr_deny = Command::new(bin)
        .args([
            "xdr",
            &b64,
            "--deny-function",
            "transfer",
            "--format",
            "json",
            "--out",
            out_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(xdr_deny.status.code(), Some(2));
    let saved = std::fs::read_to_string(&out_file).unwrap();
    let _ = std::fs::remove_file(&out_file);
    assert!(saved.contains("denied by policy: transfer"));

    // Nested `deposit` inside live host-capture must be caught by --deny-function deposit
    let host_deny = Command::new(bin)
        .args(["host-capture", "--deny-function", "deposit", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(host_deny.status.code(), Some(2));
    let host_json = String::from_utf8(host_deny.stdout).unwrap();
    assert!(host_json.contains("denied by policy: deposit"));
}

#[test]
fn cli_allow_function_allowlist_and_xdr_file_input() {
    let bin = env!("CARGO_BIN_EXE_soroban-authscope");
    let b64 = build_sample_nested_xdr_base64();
    let xdr_file = std::env::temp_dir().join("soroban_authscope_nested.xdr.b64");
    std::fs::write(&xdr_file, format!("{b64}\n")).unwrap();

    // Allow both swap and transfer -> PASS (exit 0)
    let ok = Command::new(bin)
        .args([
            "xdr",
            xdr_file.to_str().unwrap(),
            "--allow-function",
            "swap",
            "--allow-function",
            "transfer",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(ok.status.success(), "stderr={}", String::from_utf8_lossy(&ok.stderr));

    // Allow only swap -> transfer is flagged not in allowlist (exit 2)
    let fail = Command::new(bin)
        .args([
            "xdr",
            xdr_file.to_str().unwrap(),
            "--allow-function",
            "swap",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&xdr_file);
    assert_eq!(fail.status.code(), Some(2));
    assert!(String::from_utf8(fail.stdout).unwrap().contains("not in allowlist: transfer"));
}
