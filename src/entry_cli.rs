use std::fs::File;
use std::io::{self, Read, Write};

use serde_json::{json, Value};
use soroban_authscope::envelope::EnvelopeAuthSet;
use soroban_authscope::policy::Policy;
use soroban_authscope::xdr_decoder::MAX_INPUT_BYTES;
use soroban_authscope::XdrAuthDecoder;

pub(super) fn read_input(path: &str) -> Result<String, String> {
    let reader: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(path).map_err(|error| format!("cannot open input: {error}"))?)
    };
    let mut bytes = Vec::new();
    reader
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read input: {error}"))?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(format!("input exceeds {MAX_INPUT_BYTES} bytes"));
    }
    String::from_utf8(bytes).map_err(|_| "input must be UTF-8 text".into())
}

fn run_tx(command: &str, args: &[String]) -> Result<(u8, Value), (&'static str, String)> {
    let usage = || {
        (
            "usage_error",
            "expected inspect-tx FILE or check-tx FILE --policy POLICY [--allow-non-soroban] (use - for XDR stdin)".into(),
        )
    };
    let (input_path, policy_file, allow_non_soroban) = match (command, args) {
        ("inspect-tx", [input]) => (input, None, false),
        ("check-tx", [input, flag, policy]) if flag == "--policy" && policy != "-" => {
            (input, Some(policy), false)
        }
        ("check-tx", [input, flag, policy, opt])
            if flag == "--policy" && policy != "-" && opt == "--allow-non-soroban" =>
        {
            (input, Some(policy), true)
        }
        ("check-tx", [input, opt, flag, policy])
            if opt == "--allow-non-soroban" && flag == "--policy" && policy != "-" =>
        {
            (input, Some(policy), true)
        }
        _ => return Err(usage()),
    };

    let raw = read_input(input_path).map_err(|error| ("input_error", error))?;
    let envelope = XdrAuthDecoder::decode_envelope_base64(&raw)
        .map_err(|error| (error.status(), error.to_string()))?;
    let auth_set =
        EnvelopeAuthSet::extract(&envelope).map_err(|error| (error.status(), error.to_string()))?;

    let mut report = json!({
        "schema_version": 1,
        "status": "decoded",
        "credential_verification": "not_checked",
        "runtime_authorization": "not_checked",
    });

    let Some(policy_file) = policy_file else {
        report["envelope"] =
            serde_json::to_value(&auth_set).map_err(|error| ("report_error", error.to_string()))?;
        return Ok((0, report));
    };

    let policy_json = read_input(policy_file).map_err(|error| ("invalid_policy", error))?;
    let policy = Policy::from_json(&policy_json).map_err(|error| ("invalid_policy", error))?;
    let (code, evaluation) = auth_set.evaluate(&policy, allow_non_soroban);
    report["status"] = json!(evaluation.status);
    report["envelope"] =
        serde_json::to_value(&evaluation).map_err(|error| ("report_error", error.to_string()))?;
    Ok((code, report))
}

fn run(command: &str, args: &[String]) -> Result<(u8, Value), (&'static str, String)> {
    if matches!(command, "inspect-tx" | "check-tx") {
        return run_tx(command, args);
    }
    let usage = || {
        (
            "usage_error",
            "expected inspect FILE or check FILE --policy POLICY (use - for XDR stdin)".into(),
        )
    };
    let (input, policy_file) = match (command, args) {
        ("inspect" | "xdr", [input]) => (input, None),
        ("check", [input, flag, policy]) if flag == "--policy" && policy != "-" => {
            (input, Some(policy))
        }
        _ => return Err(usage()),
    };
    let input = if command == "xdr" && !std::path::Path::new(input).is_file() && input != "-" {
        input.clone()
    } else {
        read_input(input).map_err(|error| ("input_error", error))?
    };
    let entry = XdrAuthDecoder::decode_entry_base64(&input)
        .map_err(|error| (error.status(), error.to_string()))?;
    let entry_sha256 = XdrAuthDecoder::entry_sha256_hex(&entry)
        .map_err(|error| ("report_error", error.to_string()))?;
    let mut report = json!({
        "schema_version": 1,
        "status": "decoded",
        "entry_xdr_sha256": entry_sha256,
        "credential_verification": "not_checked",
        "runtime_authorization": "not_checked",
    });
    let Some(policy_file) = policy_file else {
        report["entry"] =
            serde_json::to_value(&entry).map_err(|error| ("report_error", error.to_string()))?;
        report["entry_xdr_base64"] = json!(XdrAuthDecoder::encode_entry_base64(&entry)
            .map_err(|error| ("report_error", error.to_string()))?);
        return Ok((0, report));
    };
    let json = read_input(policy_file).map_err(|error| ("invalid_policy", error))?;
    let policy = Policy::from_json(&json).map_err(|error| ("invalid_policy", error))?;
    match policy.evaluate(&entry) {
        Ok(findings) => {
            let (code, status) = if findings.is_empty() {
                (0, "policy_pass")
            } else {
                (2, "policy_fail")
            };
            report["status"] = json!(status);
            report["findings"] = json!(findings);
            Ok((code, report))
        }
        Err(error) => {
            report["status"] = json!("unsupported_policy_input");
            report["path"] = json!(error.path);
            report["message"] = json!(error.to_string());
            Ok((1, report))
        }
    }
}

pub(super) fn execute(command: &str, args: &[String]) -> u8 {
    let (code, report) = run(command, args).unwrap_or_else(|(status, message)| {
        (
            1,
            json!({
                "schema_version": 1,
                "status": status,
                "credential_verification": "not_checked",
                "runtime_authorization": "not_checked",
                "message": message,
            }),
        )
    });
    let mut stdout = io::stdout().lock();
    if let Err(error) = serde_json::to_writer_pretty(&mut stdout, &report)
        .map_err(io::Error::other)
        .and_then(|_| writeln!(stdout))
        .and_then(|_| stdout.flush())
    {
        eprintln!("cannot write report: {error}");
        return 1;
    }
    code
}
