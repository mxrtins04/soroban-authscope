//! Offline replay of compact public Protocol 30 receipt and simulation snapshots.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use soroban_authscope::{policy::Policy, EnvelopeAuthSet, SigningGate, XdrAuthDecoder};
use stellar_xdr::{
    HostFunction, LedgerHeaderHistoryEntry, Limits, OperationBody, ReadXdr, ScAddress,
    ScEnvMetaEntry, ScSymbol, ScVal, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, TransactionEnvelope, WriteXdr,
};

const CAPTURE: &str = include_str!("fixtures/testnet-protocol30/capture.json");

fn capture() -> Value {
    serde_json::from_str(CAPTURE).unwrap()
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn is_digest(value: &str) -> bool {
    value.len() == 64 && hex::decode(value).is_ok()
}

fn root(entry: &SorobanAuthorizationEntry) -> &stellar_xdr::InvokeContractArgs {
    let SorobanAuthorizedFunction::ContractFn(call) = &entry.root_invocation.function else {
        panic!("expected contract function");
    };
    call
}

fn check_entry(record: &Value) -> SorobanAuthorizationEntry {
    let encoded = field(record, "entry_xdr");
    let entry = XdrAuthDecoder::decode_entry_base64(encoded).unwrap();
    assert_eq!(
        XdrAuthDecoder::encode_entry_base64(&entry).unwrap(),
        encoded
    );
    assert_eq!(
        XdrAuthDecoder::entry_sha256_hex(&entry).unwrap(),
        field(record, "entry_sha256")
    );
    let original = field(record, "original_entry_sha256");
    assert!(is_digest(original));
    assert_eq!(
        original != field(record, "entry_sha256"),
        record["signature_removed"].as_bool().unwrap()
    );
    let kind = match &entry.credentials {
        SorobanCredentials::SourceAccount => "sorobanCredentialsSourceAccount",
        SorobanCredentials::AddressV2(data) => {
            assert_eq!(data.signature, ScVal::Void);
            "sorobanCredentialsAddressV2"
        }
        other => panic!("unexpected recorded credential: {other:?}"),
    };
    assert_eq!(kind, field(record, "credential"));
    let call = root(&entry);
    assert_eq!(
        call.contract_address.to_string(),
        field(record, "root_contract")
    );
    assert_eq!(
        call.function_name.0.as_slice(),
        field(record, "root_function").as_bytes()
    );
    assert_eq!(
        entry.root_invocation.sub_invocations.len(),
        record["root_children"].as_u64().unwrap() as usize
    );
    entry
}

fn pin_calls(
    invocation: &SorobanAuthorizedInvocation,
    path: &mut Vec<usize>,
    rules: &mut Vec<Value>,
) {
    let SorobanAuthorizedFunction::ContractFn(call) = &invocation.function else {
        panic!("expected contract function")
    };
    rules.push(json!({"id":format!("call_{}", rules.len()), "condition":{
        "type":"require_call", "path":path, "call":{
            "contract":call.contract_address.to_string(), "function":std::str::from_utf8(call.function_name.0.as_slice()).unwrap()
        }, "args":call.args, "child_count":invocation.sub_invocations.len()
    }}));
    for (index, child) in invocation.sub_invocations.iter().enumerate() {
        path.push(index);
        pin_calls(child, path, rules);
        path.pop();
    }
}

fn exact_policy(entry: &SorobanAuthorizationEntry) -> Policy {
    let credential = match &entry.credentials {
        SorobanCredentials::SourceAccount => json!({"type":"credential", "kind":"source_account"}),
        SorobanCredentials::AddressV2(data) => {
            json!({"type":"credential", "kind":"address_v2", "address":data.address.to_string()})
        }
        other => panic!("unexpected credential {other:?}"),
    };
    let mut rules = vec![json!({"id":"credential", "condition":credential})];
    pin_calls(&entry.root_invocation, &mut vec![], &mut rules);
    Policy::from_json(&json!({"schema_version":1,"rules":rules}).to_string()).unwrap()
}

fn exercise_exact_policy(record: &Value) {
    let entry = check_entry(record);
    let policy = exact_policy(&entry);
    let approved = SigningGate::evaluate_entry_base64(field(record, "entry_xdr"), &policy).unwrap();
    assert_eq!(approved.entry_xdr_sha256, field(record, "entry_sha256"));
    assert_eq!(approved.entry, entry);
    let mut changed = entry;
    let SorobanAuthorizedFunction::ContractFn(call) = &mut changed.root_invocation.function else {
        unreachable!()
    };
    let mut args = call.args.to_vec();
    args.push(ScVal::Void);
    call.args = args.try_into().unwrap();
    let changed_b64 = XdrAuthDecoder::encode_entry_base64(&changed).unwrap();
    assert!(!policy.evaluate(&changed).unwrap().is_empty());
    assert!(SigningGate::evaluate_entry_base64(&changed_b64, &policy).is_err());
    assert!(approved.verify_signing_base64(&changed_b64).is_err());
    // An independently altered child is also rejected even when root arguments are unchanged.
    if !approved.entry.root_invocation.sub_invocations.is_empty() {
        let mut child_changed = approved.entry.clone();
        let mut children = child_changed.root_invocation.sub_invocations.to_vec();
        let SorobanAuthorizedFunction::ContractFn(child) = &mut children[0].function else {
            unreachable!()
        };
        child.function_name = ScSymbol("unexpected_call".try_into().unwrap());
        child_changed.root_invocation.sub_invocations = children.try_into().unwrap();
        assert!(!policy.evaluate(&child_changed).unwrap().is_empty());
    }
}

#[test]
fn public_receipts_are_protocol30_with_compiled_contract_metadata_and_sanitized_auth() {
    let value = capture();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(
        value["network_passphrase"],
        "Test SDF Network ; September 2015"
    );
    assert_eq!(value["rpc_url"], "https://soroban-testnet.stellar.org");
    let mut ledgers = std::collections::BTreeSet::new();
    for observation in value["ledger_headers"].as_array().unwrap() {
        let header = LedgerHeaderHistoryEntry::from_xdr_base64(
            field(observation, "header_xdr"),
            Limits::none(),
        )
        .unwrap();
        assert_eq!(header.header.ledger_version, 30);
        assert_eq!(
            header.header.ledger_seq as u64,
            observation["sequence"].as_u64().unwrap()
        );
        assert_eq!(hex::encode(header.hash.0), field(observation, "hash"));
        assert_eq!(
            hex::encode(Sha256::digest(
                header.header.to_xdr(Limits::none()).unwrap()
            )),
            hex::encode(header.hash.0)
        );
        assert!(ledgers.insert(header.header.ledger_seq as u64));
    }
    let expected = [
        (
            "25888a60134cac78237cc9a010e5805fbaa0780ec885251df47516dd9edd01bf",
            "submit",
        ),
        (
            "a5f5c3a82698b35540b238b365e92bec228ed234ee294416eed98e096b3350be",
            "open_station",
        ),
        (
            "e6d7aceb94b372fbfda2e5af162752fbdf235822b3bd093ea60f8b6dcf3cf651",
            "open",
        ),
    ];
    let transactions = value["transactions"].as_array().unwrap();
    assert_eq!(transactions.len(), expected.len());
    for (transaction, (hash, function)) in transactions.iter().zip(expected) {
        assert_eq!(field(transaction, "transaction_hash"), hash);
        assert_eq!(transaction["transaction_status"], "SUCCESS");
        assert!(ledgers.contains(&transaction["ledger_sequence"].as_u64().unwrap()));
        let contracts = transaction["contracts"].as_array().unwrap();
        let entries = transaction["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(contracts.len(), 1);
        let contract = &contracts[0];
        let record = &entries[0];
        assert_eq!(field(record, "root_function"), function);
        assert_eq!(field(record, "root_contract"), field(contract, "contract"));
        assert!(is_digest(field(contract, "wasm_sha256")));
        assert!(contract["wasm_bytes"].as_u64().unwrap() > 0);
        assert!(
            contract["instance_last_modified_ledger"].as_u64().unwrap()
                <= contract["observed_ledger"].as_u64().unwrap()
        );
        let ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(meta) =
            ScEnvMetaEntry::from_xdr_base64(field(contract, "env_meta_xdr"), Limits::none())
                .unwrap();
        assert_eq!((meta.protocol, meta.pre_release), (30, 0));
        exercise_exact_policy(record);
    }
}

#[test]
fn actual_unsigned_testnet_simulation_binds_full_width_muxed_recipient() {
    let value = capture();
    let sim = &value["simulation"];
    assert_eq!(sim["auth_mode"], "record");
    assert!(value["ledger_headers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["sequence"] == sim["ledger_sequence"]));
    let records = sim["entries"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record["signature_removed"], false);
    let entry = check_entry(record);
    let call = root(&entry);
    let SorobanCredentials::AddressV2(creds) = &entry.credentials else {
        panic!("expected AddressV2 simulation")
    };
    assert_eq!(creds.address.to_string(), field(sim, "from"));
    assert_ne!(field(sim, "source"), field(sim, "from"));
    assert_eq!(
        call.contract_address.to_string(),
        "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
    );
    assert_eq!(call.function_name.0.as_slice(), b"transfer");
    let [ScVal::Address(from), ScVal::Address(ScAddress::MuxedContract(recipient)), ScVal::I128(amount)] =
        call.args.as_slice()
    else {
        panic!("unexpected SAC signature")
    };
    assert_eq!(from.to_string(), field(sim, "from"));
    assert_eq!(
        ScAddress::MuxedContract(recipient.clone()).to_string(),
        field(sim, "recipient")
    );
    assert_eq!(recipient.id, u64::MAX);
    assert_eq!((amount.hi, amount.lo), (0, 1));
    let raw = field(sim, "unsigned_envelope_xdr");
    let envelope = XdrAuthDecoder::decode_envelope_base64(raw).unwrap();
    let TransactionEnvelope::Tx(tx) = &envelope else {
        panic!("expected v1 unsigned transaction")
    };
    assert!(tx.signatures.is_empty());
    assert!(EnvelopeAuthSet::extract(&envelope)
        .unwrap()
        .entries
        .is_empty());
    let [operation] = tx.tx.operations.as_slice() else {
        panic!("expected one operation")
    };
    let OperationBody::InvokeHostFunction(op) = &operation.body else {
        panic!("expected invoke")
    };
    let HostFunction::InvokeContract(requested) = &op.host_function else {
        panic!("expected contract call")
    };
    assert_eq!(requested, call);
    assert_eq!(
        ScVal::from_xdr_base64(field(sim, "return_value_xdr"), Limits::none()).unwrap(),
        ScVal::Void
    );

    let policy = exact_policy(&entry);
    let bound = SigningGate::evaluate_entry_base64(field(record, "entry_xdr"), &policy).unwrap();
    let mut changed = entry;
    let SorobanAuthorizedFunction::ContractFn(call) = &mut changed.root_invocation.function else {
        unreachable!()
    };
    let mut args = call.args.to_vec();
    let ScVal::Address(ScAddress::MuxedContract(recipient)) = &mut args[1] else {
        unreachable!()
    };
    recipient.id -= 1;
    call.args = args.try_into().unwrap();
    let changed = XdrAuthDecoder::encode_entry_base64(&changed).unwrap();
    assert!(SigningGate::evaluate_entry_base64(&changed, &policy).is_err());
    assert!(bound.verify_signing_base64(&changed).is_err());
    exercise_exact_policy(record);
}

#[test]
fn fixture_data_stays_below_200_kib() {
    fn fixture_bytes(path: &std::path::Path) -> u64 {
        std::fs::read_dir(path)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    return fixture_bytes(&entry.path());
                }
                match entry.path().extension().and_then(|value| value.to_str()) {
                    Some("json" | "b64" | "xdr" | "wasm") => entry.metadata().unwrap().len(),
                    _ => 0,
                }
            })
            .sum()
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let bytes: u64 = [
        "tests/fixtures",
        "examples/fixtures",
        "examples/flagship",
        "examples/testnet-rpc",
        "examples/multi-entry-treasury",
    ]
    .iter()
    .map(|dir| fixture_bytes(&root.join(dir)))
    .sum();
    assert!(
        bytes < 200 * 1024,
        "committed fixture budget exceeded: {bytes} bytes"
    );
}
