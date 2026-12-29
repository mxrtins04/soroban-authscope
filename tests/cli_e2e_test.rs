use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use soroban_authscope::XdrAuthDecoder;
use stellar_xdr::{SorobanAuthorizedFunction, SorobanCredentials};

const ENTRY: &str = "examples/flagship/router-swap.xdr.b64";
const BAD_ENTRY: &str = "examples/flagship/wrong-recipient.xdr.b64";
const POLICY: &str = "examples/flagship/policy.json";

fn run(args: &[&str], stdin: Option<&str>, expected_code: i32) -> Value {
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
fn flagship_inspects_and_checks_files_and_stdin() {
    let inspect = run(&["inspect", ENTRY], None, 0);
    assert_eq!(inspect["status"], "decoded");
    assert!(inspect["entry"]["credentials"]["address_v2"].is_object());
    assert_eq!(
        inspect["entry_xdr_base64"],
        include_str!("../examples/flagship/router-swap.xdr.b64").trim()
    );
    let checked = run(&["check", ENTRY, "--policy", POLICY], None, 0);
    assert_eq!(checked["status"], "policy_pass");
    assert_eq!(checked["credential_verification"], "not_checked");
    assert_eq!(checked["runtime_authorization"], "not_checked");
    let denied = run(&["check", BAD_ENTRY, "--policy", POLICY], None, 2);
    assert_eq!(denied["status"], "policy_fail");
    assert_eq!(denied["findings"][2]["rule_id"], "transfer");
    assert_eq!(denied["findings"][2]["path"], serde_json::json!([0, 0]));
    let piped = run(
        &["check", "-", "--policy", POLICY],
        Some(inspect["entry_xdr_base64"].as_str().unwrap()),
        0,
    );
    assert_eq!(checked, piped);
}

#[test]
fn malformed_missing_oversized_and_unknown_options_cannot_pass() {
    for (input, status) in [
        ("!!!", "invalid_or_unsupported_xdr"),
        ("AAAAAg==", "invalid_or_unsupported_xdr"),
        ("/////w==", "invalid_or_unsupported_xdr"),
        ("", "empty_input"),
        (&"A".repeat(256 * 1024 + 1), "input_error"),
    ] {
        let report = run(&["check", "-", "--policy", POLICY], Some(input), 1);
        assert_eq!(report["status"], status);
    }
    assert_eq!(run(&["check", ENTRY], None, 1)["status"], "usage_error");
    assert_eq!(
        run(&["inspect", ENTRY, "--deny-function", "mint"], None, 1)["status"],
        "usage_error"
    );
}

#[test]
fn known_unsupported_constructs_are_inspectable_and_cannot_pass_policy() {
    let seed = XdrAuthDecoder::decode_entry_base64(include_str!(
        "../examples/flagship/router-swap.xdr.b64"
    ))
    .unwrap();
    let mut entry = seed.clone();
    entry.root_invocation.function =
        SorobanAuthorizedFunction::CreateContractV2HostFn(Default::default());
    let encoded = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
    assert_eq!(
        run(&["inspect", "-"], Some(&encoded), 0)["entry_xdr_base64"],
        encoded
    );
    let report = run(&["check", "-", "--policy", POLICY], Some(&encoded), 1);
    assert_eq!(report["status"], "unsupported_policy_input");
    assert!(report["message"]
        .as_str()
        .unwrap()
        .contains("CreateContractV2HostFn"));

    let mut entry = seed;
    entry.credentials = SorobanCredentials::AddressWithDelegates(Default::default());
    let encoded = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
    assert_eq!(
        run(&["inspect", "-"], Some(&encoded), 0)["entry_xdr_base64"],
        encoded
    );
    let report = run(&["check", "-", "--policy", POLICY], Some(&encoded), 1);
    assert!(report["message"]
        .as_str()
        .unwrap()
        .contains("delegated credentials"));
}

#[test]
fn cli_version_flag_and_release_metadata_are_consistent() {
    let expected_version = env!("CARGO_PKG_VERSION");
    assert_eq!(expected_version, "0.2.0");

    for flag in ["--version", "-V"] {
        let out = Command::new(env!("CARGO_BIN_EXE_soroban-authscope"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("soroban-authscope {expected_version}\n")
        );
    }

    for invalid in [vec!["--version", "extra"], vec!["--help", "extra"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_soroban-authscope"))
            .args(&invalid)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for pkg_rel in [
        "adapters/core/package.json",
        "adapters/oz-relayer/package.json",
        "adapters/smart-account-kit/package.json",
    ] {
        let pkg: Value =
            serde_json::from_str(&std::fs::read_to_string(root.join(pkg_rel)).unwrap()).unwrap();
        assert_eq!(
            pkg["version"].as_str(),
            Some(expected_version),
            "version drift in {pkg_rel}"
        );
        assert_eq!(pkg["license"].as_str(), Some("Apache-2.0 OR MIT"));
        assert!(pkg["repository"]["url"]
            .as_str()
            .unwrap()
            .contains("mxrtins04/soroban-authscope"));
    }

    let mit = std::fs::read_to_string(root.join("LICENSE-MIT")).unwrap();
    let apache = std::fs::read_to_string(root.join("LICENSE-APACHE")).unwrap();
    assert!(!mit.contains("<year>") && !mit.contains("<copyright holders>"));
    assert!(apache.contains("Apache License"));

    let changelog = std::fs::read_to_string(root.join("CHANGELOG.md")).unwrap();
    assert!(changelog.contains(&format!("## [{expected_version}]")));
    assert!(changelog.contains("CAP-0084"));
    assert!(changelog.contains("action.yml"));
}

#[cfg(feature = "legacy-mock-demo")]
#[test]
fn mock_host_capture_retains_depth_and_function_checks() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_soroban-authscope"))
            .arg("host-capture")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["--max-depth", "2"]).status.success());
    assert_eq!(run(&["--max-depth", "0"]).status.code(), Some(2));
    assert_eq!(run(&["--deny-function", "deposit"]).status.code(), Some(2));
}
