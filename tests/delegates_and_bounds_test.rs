use serde_json::json;
use soroban_authscope::{policy::Policy, XdrAuthDecoder};
use stellar_xdr::{
    AccountId, ContractId, Hash, Int128Parts, PublicKey, ScAddress, ScVal,
    SorobanAddressCredentials, SorobanAddressCredentialsWithDelegates, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanCredentials, SorobanDelegateSignature, UInt128Parts, Uint256,
};

const ENTRY_B64: &str = include_str!("../examples/flagship/router-swap.xdr.b64");

fn account(seed: u8) -> ScAddress {
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
        [seed; 32],
    ))))
}

fn contract(seed: u8) -> ScAddress {
    ScAddress::Contract(ContractId(Hash([seed; 32])))
}

fn delegate(address: ScAddress, nested: Vec<SorobanDelegateSignature>) -> SorobanDelegateSignature {
    SorobanDelegateSignature {
        address,
        signature: ScVal::Void,
        nested_delegates: nested.try_into().unwrap(),
    }
}

fn entry_with_delegates(delegates: Vec<SorobanDelegateSignature>) -> SorobanAuthorizationEntry {
    let mut entry = XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap();
    let SorobanCredentials::AddressV2(addr_creds) = entry.credentials else {
        panic!("expected AddressV2 in flagship fixture");
    };
    entry.credentials =
        SorobanCredentials::AddressWithDelegates(SorobanAddressCredentialsWithDelegates {
            address_credentials: SorobanAddressCredentials {
                address: addr_creds.address,
                nonce: addr_creds.nonce,
                signature_expiration_ledger: addr_creds.signature_expiration_ledger,
                signature: ScVal::Void,
            },
            delegates: delegates.try_into().unwrap(),
        });
    entry
}

#[test]
fn cap71_delegate_tree_policy_pins_exact_order_and_nesting() {
    let d1 = account(11);
    let d2 = contract(12);
    let d3 = account(13);
    let intruder = account(99);

    let entry = entry_with_delegates(vec![
        delegate(d1.clone(), vec![delegate(d3.clone(), vec![])]),
        delegate(d2.clone(), vec![]),
    ]);
    let root_addr = match &entry.credentials {
        SorobanCredentials::AddressWithDelegates(data) => {
            data.address_credentials.address.to_string()
        }
        _ => unreachable!(),
    };

    // Re-encode and decode round-trip preserves full CAP-71 delegate tree
    let encoded = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
    let decoded = XdrAuthDecoder::decode_entry_base64(&encoded).unwrap();
    assert_eq!(decoded, entry);

    let policy_json = json!({
        "schema_version": 1,
        "rules": [
            {
                "id": "delegated_signer",
                "condition": {
                    "type": "credential",
                    "kind": "address_with_delegates",
                    "address": root_addr,
                    "delegates": [
                        {
                            "address": d1.to_string(),
                            "nested_delegates": [
                                { "address": d3.to_string() }
                            ]
                        },
                        { "address": d2.to_string() }
                    ]
                }
            }
        ]
    });
    let policy = Policy::from_json(&policy_json.to_string()).unwrap();
    assert!(policy.evaluate(&decoded).unwrap().is_empty());

    // Reordered top-level delegates fail
    let reordered = entry_with_delegates(vec![
        delegate(d2.clone(), vec![]),
        delegate(d1.clone(), vec![delegate(d3.clone(), vec![])]),
    ]);
    let findings = policy.evaluate(&reordered).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "delegated_signer");

    // Missing nested delegate fails
    let missing_nested = entry_with_delegates(vec![
        delegate(d1.clone(), vec![]),
        delegate(d2.clone(), vec![]),
    ]);
    assert_eq!(policy.evaluate(&missing_nested).unwrap().len(), 1);

    // Substituted delegate address fails
    let substituted = entry_with_delegates(vec![
        delegate(d1, vec![delegate(intruder, vec![])]),
        delegate(d2, vec![]),
    ]);
    assert_eq!(policy.evaluate(&substituted).unwrap().len(), 1);
}

#[test]
fn arg_bounds_enforces_inclusive_limits_and_strict_scval_widths() {
    let entry = XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap();

    // Flagship transfer at [0, 0] has i128 amount = 50_000_000 at arg index 2
    let inclusive_pass = Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [
                {
                    "id": "transfer_cap",
                    "condition": {
                        "type": "arg_bounds",
                        "path": [0, 0],
                        "arg_index": 2,
                        "value_type": "i128",
                        "min": "1",
                        "max": "50000000"
                    }
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    assert!(inclusive_pass.evaluate(&entry).unwrap().is_empty());

    // Exceeding max by 1 fails
    let over_max = Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [
                {
                    "id": "transfer_cap",
                    "condition": {
                        "type": "arg_bounds",
                        "path": [0, 0],
                        "arg_index": 2,
                        "value_type": "i128",
                        "max": "49999999"
                    }
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let findings = over_max.evaluate(&entry).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "transfer_cap");
    assert_eq!(findings[0].path, vec![0, 0]);
    assert!(findings[0].message.contains("exceeds maximum 49999999"));

    // Mixed-width rejection: U32 value must NOT satisfy an i128 bound
    let mut mixed_width = entry.clone();
    let mut pool = mixed_width.root_invocation.sub_invocations[0].clone();
    let mut transfer = pool.sub_invocations[0].clone();
    if let SorobanAuthorizedFunction::ContractFn(call) = &mut transfer.function {
        let mut args = call.args.to_vec();
        args[2] = ScVal::U32(50_000_000);
        call.args = args.try_into().unwrap();
    }
    pool.sub_invocations = vec![transfer].try_into().unwrap();
    mixed_width.root_invocation.sub_invocations = vec![pool].try_into().unwrap();
    let type_findings = inclusive_pass.evaluate(&mixed_width).unwrap();
    assert_eq!(type_findings.len(), 1);
    assert!(type_findings[0].message.contains("unexpected ScVal type"));

    // Extreme 128-bit values (negative i128 and large u128) do not overflow
    let mut extreme = entry;
    let mut pool = extreme.root_invocation.sub_invocations[0].clone();
    let mut transfer = pool.sub_invocations[0].clone();
    if let SorobanAuthorizedFunction::ContractFn(call) = &mut transfer.function {
        let mut args = call.args.to_vec();
        args[0] = ScVal::I128(Int128Parts {
            hi: i64::MIN,
            lo: 0,
        }); // i128::MIN
        args[1] = ScVal::U128(UInt128Parts {
            hi: u64::MAX,
            lo: u64::MAX,
        }); // u128::MAX
        call.args = args.try_into().unwrap();
    }
    pool.sub_invocations = vec![transfer].try_into().unwrap();
    extreme.root_invocation.sub_invocations = vec![pool].try_into().unwrap();

    let extreme_policy = Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [
                {
                    "id": "min_i128",
                    "condition": {
                        "type": "arg_bounds",
                        "path": [0, 0],
                        "arg_index": 0,
                        "value_type": "i128",
                        "min": i128::MIN.to_string(),
                        "max": "-1"
                    }
                },
                {
                    "id": "max_u128",
                    "condition": {
                        "type": "arg_bounds",
                        "path": [0, 0],
                        "arg_index": 1,
                        "value_type": "u128",
                        "min": "0",
                        "max": u128::MAX.to_string()
                    }
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    assert!(extreme_policy.evaluate(&extreme).unwrap().is_empty());

    // Invalid policies (min > max, overflow, missing both bounds) are rejected at load time
    assert!(Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [{
                "id": "inverted",
                "condition": {
                    "type": "arg_bounds",
                    "path": [],
                    "arg_index": 0,
                    "value_type": "u64",
                    "min": "100",
                    "max": "50"
                }
            }]
        })
        .to_string()
    )
    .is_err());

    assert!(Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [{
                "id": "overflow",
                "condition": {
                    "type": "arg_bounds",
                    "path": [],
                    "arg_index": 0,
                    "value_type": "u32",
                    "max": "4294967296"
                }
            }]
        })
        .to_string()
    )
    .is_err());
}
