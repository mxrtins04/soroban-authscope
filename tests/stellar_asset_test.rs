use serde_json::json;
use soroban_authscope::{policy::Policy, XdrAuthDecoder};
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig},
    token, Address, Env,
};
use stellar_xdr::{
    Int128Parts, InvokeContractArgs, ScAddress, ScSymbol, ScVal, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials,
};

#[test]
fn built_in_stellar_asset_contract_enforces_the_same_transfer_arguments() {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    let asset = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let sender = asset.issuer().address();
    let recipient = Address::generate(&env);
    let other = Address::generate(&env);
    let token = asset.address();
    let client = token::TokenClient::new(&env, &token);
    env.host()
        .set_source_account((&sender).try_into().unwrap())
        .unwrap();

    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: (&token).into(),
                function_name: ScSymbol("transfer".try_into().unwrap()),
                args: vec![
                    (&sender).into(),
                    (&recipient).into(),
                    ScVal::I128(Int128Parts { hi: 0, lo: 50 }),
                ]
                .try_into()
                .unwrap(),
            }),
            sub_invocations: Default::default(),
        },
    };
    let source = json!({
        "schema_version": 1,
        "rules": [
            { "id": "source", "condition": { "type": "credential", "kind": "source_account" } },
            { "id": "transfer", "condition": {
                "type": "require_call", "path": [],
                "call": { "contract": ScAddress::from(&token).to_string(), "function": "transfer" },
                "args": [ScVal::from(&sender), ScVal::from(&recipient), ScVal::I128(Int128Parts { hi: 0, lo: 50 })],
                "child_count": 0
            } }
        ]
    });
    let policy = Policy::from_json(&source.to_string()).unwrap();
    let encoded = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
    let decoded = XdrAuthDecoder::decode_entry_base64(&encoded).unwrap();
    assert!(policy.evaluate(&decoded).unwrap().is_empty());

    env.set_auths(std::slice::from_ref(&decoded));
    let denied = env.try_invoke_contract::<(), soroban_sdk::Error>(
        &token,
        &soroban_sdk::Symbol::new(&env, "transfer"),
        soroban_sdk::IntoVal::into_val(&(sender.clone(), other.clone(), 50_i128), &env),
    );
    assert_eq!(
        denied,
        Err(Ok(soroban_sdk::Error::from_type_and_code(
            stellar_xdr::ScErrorType::Context,
            stellar_xdr::ScErrorCode::InvalidAction,
        )))
    );
    let diagnostics = env.host().get_diagnostic_events().unwrap();
    assert!(
        diagnostics.0.iter().any(|event| {
            let stellar_xdr::ContractEventBody::V0(body) = &event.event.body;
            body.topics
                .contains(&ScVal::Error(stellar_xdr::ScError::Auth(
                    stellar_xdr::ScErrorCode::InvalidAction,
                )))
        }),
        "{diagnostics:?}"
    );
    assert_eq!(client.balance(&other), 0);

    let mut altered = decoded.clone();
    let SorobanAuthorizedFunction::ContractFn(args) = &mut altered.root_invocation.function else {
        panic!("expected transfer call");
    };
    let mut changed = args.args.to_vec();
    changed[1] = ScVal::from(&other);
    args.args = changed.try_into().unwrap();
    assert_eq!(policy.evaluate(&altered).unwrap()[0].rule_id, "transfer");

    env.set_auths(&[decoded]);
    client.transfer(&sender, &recipient, &50);
    assert_eq!(client.balance(&recipient), 50);

    env.set_auths(&[altered]);
    client.transfer(&sender, &other, &50);
    assert_eq!(client.balance(&other), 50);
}
