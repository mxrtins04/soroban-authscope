use serde_json::Value;
use soroban_authscope::{policy::Policy, XdrAuthDecoder};
use stellar_xdr::{
    ContractId, Hash, ScAddress, ScVal, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials,
};

const ENTRY: &str = include_str!("../examples/flagship/router-swap.xdr.b64");
const POLICY: &str = include_str!("../examples/flagship/policy.json");

fn fixture() -> SorobanAuthorizationEntry {
    XdrAuthDecoder::decode_entry_base64(ENTRY).unwrap()
}

fn token(entry: &mut SorobanAuthorizationEntry) -> SorobanAuthorizedInvocation {
    entry.root_invocation.sub_invocations[0].sub_invocations[0].clone()
}

fn replace_token(entry: &mut SorobanAuthorizationEntry, child: SorobanAuthorizedInvocation) {
    let mut pool = entry.root_invocation.sub_invocations[0].clone();
    pool.sub_invocations = vec![child].try_into().unwrap();
    entry.root_invocation.sub_invocations = vec![pool].try_into().unwrap();
}

#[test]
fn clean_entry_passes_and_wrong_recipient_fails_at_all_three_paths() {
    let policy = Policy::from_json(POLICY).unwrap();
    assert!(policy.evaluate(&fixture()).unwrap().is_empty());
    let entry = XdrAuthDecoder::decode_entry_base64(include_str!(
        "../examples/flagship/wrong-recipient.xdr.b64"
    ))
    .unwrap();
    let findings = policy.evaluate(&entry).unwrap();
    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.rule_id)
            .collect::<Vec<_>>(),
        ["route", "pool", "transfer"]
    );
    assert_eq!(findings[2].path, [0, 0]);
    assert_eq!(findings[2].calls[2].function, "transfer");
    assert!(findings[2].message.contains("argument 1"));
}

#[test]
fn policy_checks_contract_function_and_argument_type_separately() {
    let policy = Policy::from_json(POLICY).unwrap();
    let mut entry = fixture();
    let mut child = token(&mut entry);
    let SorobanAuthorizedFunction::ContractFn(call) = &mut child.function else {
        panic!("expected transfer contract call");
    };
    call.contract_address = ScAddress::Contract(ContractId(Hash([7; 32])));
    replace_token(&mut entry, child);
    let findings = policy.evaluate(&entry).unwrap();
    assert!(findings.iter().any(|f| f.rule_id == "blocked_contracts"));
    assert!(findings.iter().any(|f| f.rule_id == "allowed_contracts"));

    let mut entry = fixture();
    let mut child = token(&mut entry);
    let SorobanAuthorizedFunction::ContractFn(call) = &mut child.function else {
        panic!("expected transfer contract call");
    };
    call.function_name.0 = "mint".try_into().unwrap();
    replace_token(&mut entry, child);
    let findings = policy.evaluate(&entry).unwrap();
    assert!(findings.iter().any(|f| f.rule_id == "no_token_mint"));
    assert!(findings.iter().any(|f| f.rule_id == "allowed_functions"));

    let mut entry = fixture();
    let mut child = token(&mut entry);
    let SorobanAuthorizedFunction::ContractFn(call) = &mut child.function else {
        panic!("expected transfer contract call");
    };
    let mut args = call.args.to_vec();
    args[2] = ScVal::U32(50_000_000);
    call.args = args.try_into().unwrap();
    replace_token(&mut entry, child);
    let findings = policy.evaluate(&entry).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "transfer");
    assert!(findings[0].message.contains("argument 2"));
}

#[test]
fn missing_or_extra_calls_fail_and_depth_boundary_is_inclusive() {
    let policy = Policy::from_json(POLICY).unwrap();
    let mut entry = fixture();
    let mut child = token(&mut entry);
    child.sub_invocations = vec![child.clone()].try_into().unwrap();
    replace_token(&mut entry, child);
    let findings = policy.evaluate(&entry).unwrap();
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "depth" && f.path == [0, 0, 0]));
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "transfer" && f.message.contains("child invocations")));

    let child = token(&mut fixture());
    entry.root_invocation.sub_invocations = vec![child].try_into().unwrap();
    let findings = policy.evaluate(&entry).unwrap();
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "pool" && f.path == [0]));
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "transfer" && f.message.contains("missing required")));
}

#[test]
fn missing_arguments_and_confused_credentials_fail() {
    let policy = Policy::from_json(POLICY).unwrap();
    let mut entry = fixture();
    let mut child = token(&mut entry);
    let SorobanAuthorizedFunction::ContractFn(call) = &mut child.function else {
        panic!("expected transfer contract call");
    };
    call.args = Default::default();
    replace_token(&mut entry, child);
    let SorobanCredentials::AddressV2(data) = entry.credentials else {
        panic!("expected AddressV2");
    };
    for credentials in [
        SorobanCredentials::SourceAccount,
        SorobanCredentials::Address(data),
    ] {
        entry.credentials = credentials;
        let findings = policy.evaluate(&entry).unwrap();
        assert!(findings.iter().any(|f| f.rule_id == "expected_signer"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "transfer" && f.message.contains("expected 3 arguments")));
    }
}

#[test]
fn invalid_policies_are_rejected_before_evaluation() {
    let mut value: Value = serde_json::from_str(POLICY).unwrap();
    value["rules"][1]["id"] = value["rules"][0]["id"].clone();
    assert!(Policy::from_json(&value.to_string())
        .err()
        .unwrap()
        .contains("duplicate rule ID"));
    let mut value: Value = serde_json::from_str(POLICY).unwrap();
    value["rules"][7]["condition"]["path"] = value["rules"][6]["condition"]["path"].clone();
    assert!(Policy::from_json(&value.to_string())
        .err()
        .unwrap()
        .contains("duplicate require_call"));
    assert!(Policy::from_json(r#"{"schema_version":1,"rules":[]}"#).is_err());
    assert!(Policy::from_json(&POLICY.replace("child_count", "child_cuont")).is_err());
}

#[test]
fn changing_policy_changes_the_decision_for_the_same_input() {
    let mut rules: Value = serde_json::from_str(POLICY).unwrap();
    let entry = XdrAuthDecoder::decode_entry_base64(include_str!(
        "../examples/flagship/wrong-recipient.xdr.b64"
    ))
    .unwrap();
    let SorobanAuthorizedFunction::ContractFn(router) = &entry.root_invocation.function else {
        panic!("expected router contract call");
    };
    for rule in rules["rules"].as_array_mut().unwrap() {
        if rule["condition"]["type"] == "require_call" {
            rule["condition"]["args"][1] = serde_json::to_value(&router.args[1]).unwrap();
        }
    }
    let amended = Policy::from_json(&rules.to_string()).unwrap();
    assert!(amended.evaluate(&entry).unwrap().is_empty());
    assert_eq!(amended.evaluate(&fixture()).unwrap().len(), 3);
}
