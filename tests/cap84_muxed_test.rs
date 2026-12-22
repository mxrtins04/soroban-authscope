//! CAP-0084 muxed-contract and CAP-71 delegate policy coverage (Protocol 30).

use serde_json::json;
use soroban_authscope::{policy::Policy, XdrAuthDecoder};
use stellar_xdr::{
    AccountId, ContractId, Hash, InvokeContractArgs, MuxedContract, PublicKey, ScAddress, ScSymbol,
    ScVal, SorobanAddressCredentials, SorobanAddressCredentialsWithDelegates,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, SorobanDelegateSignature, Uint256,
};

fn contract_id(seed: u8) -> ContractId {
    ContractId(Hash([seed; 32]))
}

fn contract_str(seed: u8) -> String {
    ScAddress::Contract(contract_id(seed)).to_string()
}

fn muxed(seed: u8, id: u64) -> ScAddress {
    ScAddress::MuxedContract(MuxedContract {
        id,
        contract_id: contract_id(seed),
    })
}

fn entry_targeting(target: ScAddress, function: &str) -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: target,
                function_name: ScSymbol(function.try_into().unwrap()),
                args: Default::default(),
            }),
            sub_invocations: Default::default(),
        },
    }
}

fn policy(rules: serde_json::Value) -> Result<Policy, String> {
    Policy::from_json(&json!({ "schema_version": 1, "rules": rules }).to_string())
}

fn muxed_rule(seed: u8, id: u64) -> serde_json::Value {
    json!({ "id": "mux", "condition": { "type": "muxed_contracts",
        "targets": [{ "contract": contract_str(seed), "id": id }] } })
}

#[test]
fn cap84_muxed_target_without_opt_in_rule_is_unsupported() {
    let p = policy(json!([{ "id": "depth", "condition": { "type": "max_depth", "depth": 2 } }]))
        .unwrap();
    let err = p
        .evaluate(&entry_targeting(muxed(7, 1), "transfer"))
        .unwrap_err();
    assert_eq!(
        err.reason,
        "muxed contract target without muxed_contracts rule"
    );
}

#[test]
fn cap84_listed_muxed_target_passes_and_base_contract_rules_still_apply() {
    let p = policy(json!([
        muxed_rule(7, 42),
        { "id": "allow", "condition": { "type": "allow_contracts", "contracts": [contract_str(7)] } },
        { "id": "deny", "condition": { "type": "deny_functions",
            "calls": [{ "contract": contract_str(7), "function": "burn" }] } }
    ]))
    .unwrap();
    assert!(p
        .evaluate(&entry_targeting(muxed(7, 42), "transfer"))
        .unwrap()
        .is_empty());

    let findings = p.evaluate(&entry_targeting(muxed(7, 42), "burn")).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "deny");
}

#[test]
fn cap84_unlisted_mux_id_or_contract_fails_closed() {
    let p = policy(json!([muxed_rule(7, 42)])).unwrap();
    for target in [muxed(7, 43), muxed(8, 42), muxed(7, u64::MAX)] {
        let err = p
            .evaluate(&entry_targeting(target, "transfer"))
            .unwrap_err();
        assert_eq!(
            err.reason,
            "muxed contract target absent from muxed_contracts"
        );
    }
}

#[test]
fn cap84_plain_contract_targets_unaffected_by_muxed_rule() {
    let p = policy(json!([muxed_rule(7, 42)])).unwrap();
    let plain = entry_targeting(ScAddress::Contract(contract_id(9)), "transfer");
    assert!(p.evaluate(&plain).unwrap().is_empty());
}

#[test]
fn cap84_muxed_rule_rejects_malformed_definitions() {
    let bad = [
        json!([{ "id": "m", "condition": { "type": "muxed_contracts", "targets": [] } }]),
        json!([{ "id": "m", "condition": { "type": "muxed_contracts",
            "targets": [{ "contract": "not-an-address", "id": 1 }] } }]),
        json!([{ "id": "m", "condition": { "type": "muxed_contracts",
            "targets": [{ "contract": contract_str(1), "id": -1 }] } }]),
        json!([{ "id": "m", "condition": { "type": "muxed_contracts",
            "targets": [{ "contract": contract_str(1), "id": "7" }] } }]),
        json!([{ "id": "m", "condition": { "type": "muxed_contracts",
            "targets": [{ "contract": contract_str(1), "id": 1, "extra": 0 }] } }]),
        json!([{ "id": "m", "condition": { "type": "muxed_contracts",
            "targets": [{ "contract": contract_str(1), "id": 1 }, { "contract": contract_str(1), "id": 1 }] } }]),
        json!([muxed_rule(1, 1), { "id": "m2", "condition": { "type": "muxed_contracts",
            "targets": [{ "contract": contract_str(2), "id": 2 }] } }]),
    ];
    for rules in bad {
        assert!(policy(rules).is_err());
    }
    // An account-style strkey is not a valid base contract for a muxed target.
    let account = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([1; 32]))));
    let rules = json!([{ "id": "m", "condition": { "type": "muxed_contracts",
        "targets": [{ "contract": account.to_string(), "id": 1 }] } }]);
    assert!(policy(rules).is_err());
}

#[test]
fn cap84_muxed_nested_invocation_is_checked_at_every_depth() {
    let p = policy(json!([muxed_rule(7, 42)])).unwrap();
    let mut entry = entry_targeting(ScAddress::Contract(contract_id(7)), "outer");
    let child = entry_targeting(muxed(7, 5), "inner").root_invocation;
    entry.root_invocation.sub_invocations = vec![child].try_into().unwrap();
    let err = p.evaluate(&entry).unwrap_err();
    assert_eq!(err.path, vec![0]);
}

#[test]
fn cap84_digest_binds_mux_id_and_base_contract() {
    let digest = |t| XdrAuthDecoder::entry_sha256_hex(&entry_targeting(t, "transfer")).unwrap();
    let a = digest(muxed(7, 1));
    assert_eq!(a, digest(muxed(7, 1)));
    assert_ne!(a, digest(muxed(7, 2)));
    assert_ne!(a, digest(muxed(8, 1)));
    assert_ne!(a, digest(ScAddress::Contract(contract_id(7))));
}

#[test]
fn cap84_muxed_entry_survives_base64_round_trip() {
    let entry = entry_targeting(muxed(3, 0xDEAD_BEEF_CAFE), "transfer");
    let b64 = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
    assert_eq!(XdrAuthDecoder::decode_entry_base64(&b64).unwrap(), entry);
}

#[test]
fn cap84_muxed_contract_delegate_fails_closed_even_with_opt_in() {
    let p = policy(json!([
        muxed_rule(7, 1),
        { "id": "cred", "condition": { "type": "credential", "kind": "address_with_delegates",
            "address": contract_str(1),
            "delegates": [{ "address": contract_str(2) }] } }
    ]))
    .unwrap();
    let mut entry = entry_targeting(ScAddress::Contract(contract_id(7)), "transfer");
    entry.credentials =
        SorobanCredentials::AddressWithDelegates(SorobanAddressCredentialsWithDelegates {
            address_credentials: SorobanAddressCredentials {
                address: ScAddress::Contract(contract_id(1)),
                nonce: 1,
                signature_expiration_ledger: 10,
                signature: ScVal::Void,
            },
            delegates: vec![SorobanDelegateSignature {
                address: muxed(2, 9),
                signature: ScVal::Void,
                nested_delegates: Default::default(),
            }]
            .try_into()
            .unwrap(),
        });
    let err = p.evaluate(&entry).unwrap_err();
    assert_eq!(
        err.reason,
        "delegate address other than account or contract"
    );
}

#[test]
fn cap84_muxed_credential_address_fails_closed_even_with_opt_in() {
    let p = policy(json!([muxed_rule(7, 1)])).unwrap();
    let mut entry = entry_targeting(ScAddress::Contract(contract_id(7)), "transfer");
    entry.credentials = SorobanCredentials::AddressV2(SorobanAddressCredentials {
        address: muxed(7, 1),
        nonce: 1,
        signature_expiration_ledger: 10,
        signature: ScVal::Void,
    });
    let err = p.evaluate(&entry).unwrap_err();
    assert_eq!(
        err.reason,
        "credential address other than account or contract"
    );
}
