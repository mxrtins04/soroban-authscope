use soroban_authscope::XdrAuthDecoder;
use stellar_xdr::{
    ContractId, Hash, InvokeContractArgs, ScAddress, ScSymbol, ScVal, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, StringM, VecM,
};

fn build_sample_nested_auth_entry() -> SorobanAuthorizationEntry {
    let token_inv = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([2u8; 32]))),
            function_name: ScSymbol(StringM::try_from("transfer").unwrap()),
            args: VecM::try_from(vec![ScVal::U32(500)]).unwrap(),
        }),
        sub_invocations: VecM::default(),
    };

    let router_inv = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
            function_name: ScSymbol(StringM::try_from("swap").unwrap()),
            args: VecM::try_from(vec![ScVal::Symbol(ScSymbol(
                StringM::try_from("USDC").unwrap(),
            ))])
            .unwrap(),
        }),
        sub_invocations: VecM::try_from(vec![token_inv]).unwrap(),
    };

    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: router_inv,
    }
}

#[test]
fn round_trip_preserves_typed_arguments_and_tree() {
    let entry = build_sample_nested_auth_entry();
    let b64 = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
    let decoded = XdrAuthDecoder::decode_entry_base64(&b64).unwrap();
    assert_eq!(decoded, entry);
    assert_eq!(XdrAuthDecoder::encode_entry_base64(&decoded).unwrap(), b64);
}

#[test]
fn round_trip_preserves_address_credential_arms() {
    use stellar_xdr::SorobanAddressCredentials;
    let mut entry = build_sample_nested_auth_entry();
    let data = SorobanAddressCredentials {
        address: ScAddress::Contract(ContractId(Hash([3; 32]))),
        nonce: i64::MIN,
        signature_expiration_ledger: 123,
        signature: ScVal::Vec(Some(stellar_xdr::ScVec(
            vec![ScVal::I32(-1), ScVal::U32(1)].try_into().unwrap(),
        ))),
    };
    for credentials in [
        SorobanCredentials::Address(data.clone()),
        SorobanCredentials::AddressV2(data),
    ] {
        entry.credentials = credentials;
        let encoded = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
        assert_eq!(
            XdrAuthDecoder::decode_entry_base64(&encoded).unwrap(),
            entry
        );
    }
}

#[test]
fn nested_scvals_and_non_utf8_bytes_survive_xdr_and_inspection_json() {
    use stellar_xdr::{Int256Parts, ScBytes, ScMap, ScMapEntry, ScString, ScVec};
    let mut entry = build_sample_nested_auth_entry();
    let SorobanAuthorizedFunction::ContractFn(root) = &mut entry.root_invocation.function else {
        panic!("expected contract function");
    };
    let nested_args = vec![
        ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol("nested".try_into().unwrap())),
                val: ScVal::Vec(Some(ScVec(
                    vec![
                        ScVal::I64(i64::MIN),
                        ScVal::U64(u64::MAX),
                        ScVal::I256(Int256Parts {
                            hi_hi: -1,
                            hi_lo: 0,
                            lo_hi: 1,
                            lo_lo: 2,
                        }),
                        ScVal::Bytes(ScBytes(vec![0, 240, 255].try_into().unwrap())),
                        ScVal::String(ScString(vec![240, 255].try_into().unwrap())),
                        ScVal::Vec(None),
                        ScVal::Vec(Some(ScVec(Default::default()))),
                    ]
                    .try_into()
                    .unwrap(),
                ))),
            }]
            .try_into()
            .unwrap(),
        ))),
        ScVal::Map(None),
    ];
    root.args = nested_args.try_into().unwrap();
    let encoded = XdrAuthDecoder::encode_entry_base64(&entry).unwrap();
    let decoded = XdrAuthDecoder::decode_entry_base64(&encoded).unwrap();
    assert_eq!(decoded, entry);
    let json = serde_json::to_string(&decoded).unwrap();
    assert_eq!(
        serde_json::from_str::<SorobanAuthorizationEntry>(&json).unwrap(),
        entry
    );
}

#[test]
fn rejects_overdeep_xdr_and_trailing_bytes() {
    use stellar_xdr::{Limits, WriteXdr};

    let mut entry = build_sample_nested_auth_entry();
    let mut root = entry.root_invocation.clone();
    for _ in 0..70 {
        let mut parent = entry.root_invocation.clone();
        parent.sub_invocations = vec![root].try_into().unwrap();
        root = parent;
    }
    entry.root_invocation = root;
    let encoded = entry.to_xdr_base64(Limits::none()).unwrap();
    assert_eq!(
        XdrAuthDecoder::decode_entry_base64(&encoded)
            .unwrap_err()
            .status(),
        "input_limit_exceeded"
    );

    let encoded = include_str!("../examples/flagship/router-swap.xdr.b64").trim();
    assert!(!encoded.ends_with('='));
    let appended_data = format!("{encoded}AAAA");
    assert!(XdrAuthDecoder::decode_entry_base64(&appended_data).is_err());
}
