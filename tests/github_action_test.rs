//! Integration tests for the root composite GitHub Action (`action.yml`), its fail-closed
//! execution runner (`scripts/run-action.sh`), and the `cargo-deny` policy (`deny.toml`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use soroban_authscope::XdrAuthDecoder;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempHarness {
    dir: PathBuf,
    output_file: PathBuf,
    summary_file: PathBuf,
}

impl TempHarness {
    fn new() -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "authscope-action-test-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let output_file = dir.join("github_output.txt");
        let summary_file = dir.join("github_summary.md");
        fs::write(&output_file, "").unwrap();
        fs::write(&summary_file, "").unwrap();
        Self {
            dir,
            output_file,
            summary_file,
        }
    }

    fn read_outputs(&self) -> BTreeMap<String, String> {
        let raw = fs::read_to_string(&self.output_file).unwrap();
        let mut map = BTreeMap::new();
        for line in raw.lines().filter(|line| !line.is_empty()) {
            let (key, val) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed GITHUB_OUTPUT line: {line}"));
            map.insert(key.to_string(), val.to_string());
        }
        map
    }

    fn read_summary(&self) -> String {
        fs::read_to_string(&self.summary_file).unwrap()
    }
}

impl Drop for TempHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn run_action(vars: &[(&str, &str)]) -> (Option<i32>, TempHarness, String, String) {
    let harness = TempHarness::new();
    let script = repo_root().join("scripts/run-action.sh");
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .current_dir(repo_root())
        .env_remove("INPUT_MODE")
        .env_remove("INPUT_XDR_FILE")
        .env_remove("INPUT_XDR_BASE64")
        .env_remove("INPUT_POLICY")
        .env_remove("INPUT_ALLOW_NON_SOROBAN")
        .env_remove("INPUT_FAIL_ON_POLICY_FAIL")
        .env("INPUT_BINARY_PATH", env!("CARGO_BIN_EXE_soroban-authscope"))
        .env("RUNNER_TEMP", &harness.dir)
        .env("GITHUB_OUTPUT", &harness.output_file)
        .env("GITHUB_STEP_SUMMARY", &harness.summary_file);

    for (k, v) in vars {
        cmd.env(k, v);
    }

    let out = cmd.output().unwrap();
    (
        out.status.code(),
        harness,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn action_manifest_and_deny_policy_enforce_fail_closed_contracts() {
    let action_yml = fs::read_to_string(repo_root().join("action.yml")).unwrap();
    assert!(action_yml.contains("using: \"composite\""));
    for required_input in [
        "mode:",
        "xdr-file:",
        "xdr-base64:",
        "policy:",
        "allow-non-soroban:",
        "fail-on-policy-fail:",
        "binary-path:",
    ] {
        assert!(
            action_yml.contains(required_input),
            "missing action input {required_input}"
        );
    }
    for required_output in [
        "status:",
        "exit-code:",
        "xdr-sha256:",
        "findings-count:",
        "report-path:",
    ] {
        assert!(
            action_yml.contains(required_output),
            "missing action output {required_output}"
        );
    }
    // Composite run block must bind inputs through env rather than inline ${{ inputs.* }} shell interpolation.
    let (_, runs_section) = action_yml
        .split_once("runs:")
        .expect("action.yml must declare a runs section");
    let (_, run_line) = runs_section
        .split_once("run:")
        .expect("composite step must declare run command");
    assert!(
        !run_line.contains("${{ inputs."),
        "run command must not interpolate raw inputs directly into shell script"
    );

    let deny_toml = fs::read_to_string(repo_root().join("deny.toml")).unwrap();
    assert!(deny_toml.contains("unknown-registry = \"deny\""));
    assert!(deny_toml.contains("unknown-git = \"deny\""));
    assert!(deny_toml.contains("wildcards = \"deny\""));
    assert!(deny_toml.contains("yanked = \"deny\""));
    assert!(
        !deny_toml.contains("LGPL") && !deny_toml.contains("GPL"),
        "copyleft licenses must remain unallowed in deny.toml"
    );
}

#[test]
fn action_evaluates_standalone_entry_and_binds_exact_sha256_outputs() {
    let expected_entry = XdrAuthDecoder::decode_entry_base64(include_str!(
        "../examples/flagship/router-swap.xdr.b64"
    ))
    .unwrap();
    let expected_sha = XdrAuthDecoder::entry_sha256_hex(&expected_entry).unwrap();

    let (code, harness, stdout, stderr) = run_action(&[
        ("INPUT_MODE", "check"),
        ("INPUT_XDR_FILE", "examples/flagship/router-swap.xdr.b64"),
        ("INPUT_POLICY", "examples/flagship/policy.json"),
    ]);
    assert_eq!(code, Some(0), "stderr={stderr}");

    let outputs = harness.read_outputs();
    assert_eq!(
        outputs.get("status").map(String::as_str),
        Some("policy_pass")
    );
    assert_eq!(outputs.get("exit-code").map(String::as_str), Some("0"));
    assert_eq!(
        outputs.get("xdr-sha256").map(String::as_str),
        Some(expected_sha.as_str())
    );
    assert_eq!(outputs.get("findings-count").map(String::as_str), Some("0"));

    let report_path = PathBuf::from(outputs.get("report-path").unwrap());
    assert!(report_path.is_file());
    let file_report: Value =
        serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    let stdout_report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(file_report, stdout_report);
    assert_eq!(file_report["credential_verification"], "not_checked");
    assert_eq!(file_report["runtime_authorization"], "not_checked");

    let summary = harness.read_summary();
    assert!(summary.contains("policy_pass"));
    assert!(summary.contains(&expected_sha));
    assert!(summary.contains("not_checked"));
}

#[test]
fn action_handles_inline_base64_and_multi_entry_feebump_envelopes() {
    let inline_b64 = include_str!("../examples/testnet-rpc/xlm-sac-transfer.xdr.b64").trim();
    let (code, harness, _, stderr) = run_action(&[
        ("INPUT_MODE", "check"),
        ("INPUT_XDR_BASE64", inline_b64),
        ("INPUT_POLICY", "examples/testnet-rpc/policy.json"),
    ]);
    assert_eq!(code, Some(0), "stderr={stderr}");
    assert_eq!(
        harness.read_outputs().get("status").map(String::as_str),
        Some("policy_pass")
    );

    let expected_env = XdrAuthDecoder::decode_envelope_base64(include_str!(
        "../examples/multi-entry-treasury/valid-feebump-tx.xdr.b64"
    ))
    .unwrap();
    let expected_env_sha = XdrAuthDecoder::envelope_sha256_hex(&expected_env).unwrap();

    let (tx_code, tx_harness, _, tx_stderr) = run_action(&[
        ("INPUT_MODE", "check-tx"),
        (
            "INPUT_XDR_FILE",
            "examples/multi-entry-treasury/valid-feebump-tx.xdr.b64",
        ),
        ("INPUT_POLICY", "examples/multi-entry-treasury/policy.json"),
    ]);
    assert_eq!(tx_code, Some(0), "stderr={tx_stderr}");
    let tx_outputs = tx_harness.read_outputs();
    assert_eq!(
        tx_outputs.get("status").map(String::as_str),
        Some("policy_pass")
    );
    assert_eq!(
        tx_outputs.get("xdr-sha256").map(String::as_str),
        Some(expected_env_sha.as_str())
    );
    assert_eq!(
        tx_outputs.get("findings-count").map(String::as_str),
        Some("0")
    );
}

#[test]
fn action_enforces_policy_rejections_smuggled_ops_and_non_failing_regression_mode() {
    // Default fail-on-policy-fail=true exits 2 on policy violation while still writing outputs.
    let (code, harness, _, _) = run_action(&[
        ("INPUT_MODE", "check"),
        (
            "INPUT_XDR_FILE",
            "examples/flagship/wrong-recipient.xdr.b64",
        ),
        ("INPUT_POLICY", "examples/flagship/policy.json"),
    ]);
    assert_eq!(code, Some(2));
    let outputs = harness.read_outputs();
    assert_eq!(
        outputs.get("status").map(String::as_str),
        Some("policy_fail")
    );
    assert_eq!(outputs.get("exit-code").map(String::as_str), Some("2"));
    assert_eq!(outputs.get("findings-count").map(String::as_str), Some("3"));

    // Negative assertion mode (fail-on-policy-fail=false) allows CI regression checks on exit 2.
    let (soft_code, soft_harness, _, _) = run_action(&[
        ("INPUT_MODE", "check"),
        (
            "INPUT_XDR_FILE",
            "examples/flagship/wrong-recipient.xdr.b64",
        ),
        ("INPUT_POLICY", "examples/flagship/policy.json"),
        ("INPUT_FAIL_ON_POLICY_FAIL", "false"),
    ]);
    assert_eq!(soft_code, Some(0));
    assert_eq!(
        soft_harness
            .read_outputs()
            .get("exit-code")
            .map(String::as_str),
        Some("2")
    );

    // Smuggled classic Payment op is blocked by default in check-tx, and permitted only on opt-in.
    let (smuggled_code, smuggled_harness, _, _) = run_action(&[
        ("INPUT_MODE", "check-tx"),
        (
            "INPUT_XDR_FILE",
            "examples/flagship/smuggled-payment-tx.xdr.b64",
        ),
        ("INPUT_POLICY", "examples/flagship/policy.json"),
    ]);
    assert_eq!(smuggled_code, Some(2));
    let smuggled_outputs = smuggled_harness.read_outputs();
    assert_eq!(
        smuggled_outputs.get("status").map(String::as_str),
        Some("unexpected_non_soroban_operations")
    );
    assert_eq!(
        smuggled_outputs.get("findings-count").map(String::as_str),
        Some("1")
    );

    let (opted_code, opted_harness, _, _) = run_action(&[
        ("INPUT_MODE", "check-tx"),
        (
            "INPUT_XDR_FILE",
            "examples/flagship/smuggled-payment-tx.xdr.b64",
        ),
        ("INPUT_POLICY", "examples/flagship/policy.json"),
        ("INPUT_ALLOW_NON_SOROBAN", "true"),
    ]);
    assert_eq!(opted_code, Some(0));
    assert_eq!(
        opted_harness
            .read_outputs()
            .get("status")
            .map(String::as_str),
        Some("policy_pass")
    );
}

#[test]
fn action_fails_closed_on_malformed_xdr_and_invalid_configuration() {
    // Even with fail-on-policy-fail=false, malformed XDR (exit 1) must still fail closed with exit 1.
    let (bad_xdr_code, bad_xdr_harness, _, _) = run_action(&[
        ("INPUT_MODE", "check"),
        ("INPUT_XDR_BASE64", "!!!not-valid-xdr!!!"),
        ("INPUT_POLICY", "examples/flagship/policy.json"),
        ("INPUT_FAIL_ON_POLICY_FAIL", "false"),
    ]);
    assert_eq!(bad_xdr_code, Some(1));
    assert_eq!(
        bad_xdr_harness
            .read_outputs()
            .get("status")
            .map(String::as_str),
        Some("invalid_or_unsupported_xdr")
    );

    // Inspect mode succeeds without policy and rejects an unexpected policy argument.
    let (inspect_ok, inspect_harness, _, _) = run_action(&[
        ("INPUT_MODE", "inspect-tx"),
        ("INPUT_XDR_FILE", "examples/flagship/router-swap-tx.xdr.b64"),
    ]);
    assert_eq!(inspect_ok, Some(0));
    assert_eq!(
        inspect_harness
            .read_outputs()
            .get("status")
            .map(String::as_str),
        Some("decoded")
    );

    for invalid_case in [
        vec![
            ("INPUT_MODE", "host-capture"),
            ("INPUT_XDR_FILE", "examples/flagship/router-swap.xdr.b64"),
        ],
        vec![
            ("INPUT_MODE", "check; uname -a"),
            ("INPUT_XDR_FILE", "examples/flagship/router-swap.xdr.b64"),
            ("INPUT_POLICY", "examples/flagship/policy.json"),
        ],
        vec![
            ("INPUT_MODE", "check"),
            ("INPUT_XDR_FILE", "examples/flagship/router-swap.xdr.b64"),
            ("INPUT_XDR_BASE64", "AAAA"),
            ("INPUT_POLICY", "examples/flagship/policy.json"),
        ],
        vec![
            ("INPUT_MODE", "check"),
            ("INPUT_POLICY", "examples/flagship/policy.json"),
        ],
        vec![
            ("INPUT_MODE", "check"),
            ("INPUT_XDR_FILE", "examples/flagship/router-swap.xdr.b64"),
        ],
        vec![
            ("INPUT_MODE", "inspect"),
            ("INPUT_XDR_FILE", "examples/flagship/router-swap.xdr.b64"),
            ("INPUT_POLICY", "examples/flagship/policy.json"),
        ],
        vec![
            ("INPUT_MODE", "check"),
            ("INPUT_XDR_FILE", "examples/flagship/router-swap.xdr.b64"),
            ("INPUT_POLICY", "examples/flagship/policy.json"),
            ("INPUT_ALLOW_NON_SOROBAN", "true"),
        ],
        vec![
            ("INPUT_MODE", "check"),
            ("INPUT_XDR_FILE", "--help"),
            ("INPUT_POLICY", "examples/flagship/policy.json"),
        ],
    ] {
        let (code, _, _, _) = run_action(&invalid_case);
        assert_eq!(
            code,
            Some(1),
            "expected invalid case {invalid_case:?} to fail with exit 1"
        );
    }
}
