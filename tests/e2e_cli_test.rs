use soroban_authscope::{AuthScope, InvocationNode, TraceParser};

#[test]
fn test_parser_rejection_of_unsupported_version() {
    let bad_json = r#"{
        "schema_version": "99.0",
        "root": {
            "function": {
                "contract": "CA_POOL",
                "function_name": "deposit",
                "args": []
            },
            "is_authorized": true,
            "sub_invocations": []
        }
    }"#;

    let res = TraceParser::parse_json(bad_json);
    assert!(res.is_err());
    let err_str = res.unwrap_err().to_string();
    assert!(err_str.contains("Unsupported schema"));
}

#[test]
fn test_end_to_end_multicall_verification() {
    let tree = InvocationNode::new("CA_CONTRACT", "call1", vec![])
        .set_authorized(true)
        .with_sub_invocation(
            InvocationNode::new("CB_CONTRACT", "call2", vec![]).set_authorized(true),
        );

    let serialized = serde_json::to_string(&tree).unwrap();
    let parsed = TraceParser::parse_json(&serialized).unwrap();
    let scope = AuthScope::strict();
    let report = scope.analyze(&parsed).unwrap();
    assert!(report.is_clean());
    assert_eq!(report.total_nodes_scanned, 2);
}

#[test]
fn test_cli_markdown_output_format() {
    use soroban_authscope::MarkdownReporter;
    let tree = InvocationNode::new("CA_CONTRACT", "call1", vec![]).set_authorized(false);
    let scope = AuthScope::strict();
    let report = scope.analyze(&tree).unwrap_err();
    let md = MarkdownReporter::format(&report);
    assert!(md.contains("AUTHORIZATION MISMATCH DETECTED"));
    assert!(md.contains("Missing Authorization"));
}

#[test]
fn legacy_cli_labels_trace_and_rejects_unknown_options() {
    use std::process::Command;

    let run = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_soroban-authscope"))
            .arg("examples/fixtures/token_transfer_trace.json")
            .args(options)
            .output()
            .unwrap()
    };
    let output = run(&["--format", "json"]);
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["source"], "user_supplied_trace");
    assert_eq!(json["credential_verification"], "not_checked");
    assert_eq!(run(&["--allow-funcion", "transfer"]).status.code(), Some(1));
    assert_eq!(run(&["--format", "sarif"]).status.code(), Some(1));
}

#[test]
fn trace_parser_does_not_fall_back_from_a_malformed_envelope() {
    let mut node = serde_json::to_value(InvocationNode::new("C", "function", vec![])).unwrap();
    node["schema_version"] = "99.0".into();
    node["root"] = serde_json::Value::Null;
    assert!(TraceParser::parse_json(&node.to_string()).is_err());
}
