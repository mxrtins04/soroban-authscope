use serde_json::json;
use soroban_authscope::{policy::Policy, XdrAuthDecoder};
use stellar_xdr::{
    Int128Parts, InvokeContractArgs, ScAddress, ScSymbol, ScVal, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, UInt128Parts,
    WriteXdr,
};

const ENTRY_B64: &str = include_str!("../examples/flagship/router-swap.xdr.b64");
const POLICY_JSON: &str = include_str!("../examples/flagship/policy.json");

fn flagship_entry() -> SorobanAuthorizationEntry {
    XdrAuthDecoder::decode_entry_base64(ENTRY_B64).unwrap()
}

fn single_call_entry(arg: ScVal) -> SorobanAuthorizationEntry {
    let mut entry = flagship_entry();
    entry.credentials = SorobanCredentials::SourceAccount;
    entry.root_invocation.sub_invocations = Default::default();
    if let SorobanAuthorizedFunction::ContractFn(call) = &mut entry.root_invocation.function {
        call.args = vec![arg].try_into().unwrap();
    }
    entry
}

#[test]
fn contradictory_allow_and_deny_rules_fail_closed() {
    let entry = flagship_entry();
    let router = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526";
    let pool = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
    let token = "CABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGCK3";

    let policy = Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [
                { "id": "allow_all", "condition": { "type": "allow_contracts", "contracts": [router, pool, token] } },
                { "id": "deny_token", "condition": { "type": "deny_contracts", "contracts": [token] } },
                { "id": "allow_fn", "condition": { "type": "allow_functions", "calls": [
                    {"contract": router, "function": "route_swap"},
                    {"contract": pool, "function": "swap"},
                    {"contract": token, "function": "transfer"}
                ] } },
                { "id": "deny_fn", "condition": { "type": "deny_functions", "calls": [
                    {"contract": token, "function": "transfer"}
                ] } }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let findings = policy.evaluate(&entry).unwrap();
    assert!(findings.iter().any(|f| f.rule_id == "deny_token"));
    assert!(findings.iter().any(|f| f.rule_id == "deny_fn"));
}

#[test]
fn missing_path_for_arg_bounds_and_duplicate_arg_bounds_fail_closed() {
    let entry = flagship_entry();

    // Missing path [0, 0, 0] must emit a finding rather than passing vacuously
    let missing_path_policy = Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [{
                "id": "missing_bound",
                "condition": {
                    "type": "arg_bounds",
                    "path": [0, 0, 0],
                    "arg_index": 0,
                    "value_type": "i128",
                    "max": "100"
                }
            }]
        })
        .to_string(),
    )
    .unwrap();
    let findings = missing_path_policy.evaluate(&entry).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "missing_bound");
    assert!(findings[0].message.contains("missing invocation"));

    // Duplicate arg_bounds on the same (path, arg_index) must be rejected at policy load
    let dup = Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [
                {
                    "id": "b1",
                    "condition": { "type": "arg_bounds", "path": [], "arg_index": 0, "value_type": "u32", "max": "10" }
                },
                {
                    "id": "b2",
                    "condition": { "type": "arg_bounds", "path": [], "arg_index": 0, "value_type": "u32", "max": "20" }
                }
            ]
        })
        .to_string(),
    );
    assert!(dup.is_err());
}

#[test]
fn all_six_numeric_widths_enforce_strict_type_and_boundary_checks() {
    let cases: Vec<(&str, ScVal, ScVal, ScVal, ScVal, &str, &str)> = vec![
        (
            "u32",
            ScVal::U32(10),
            ScVal::U32(9),
            ScVal::U32(21),
            ScVal::I32(10),
            "10",
            "20",
        ),
        (
            "i32",
            ScVal::I32(-5),
            ScVal::I32(-11),
            ScVal::I32(11),
            ScVal::U32(5),
            "-10",
            "10",
        ),
        (
            "u64",
            ScVal::U64(100),
            ScVal::U64(99),
            ScVal::U64(201),
            ScVal::I64(100),
            "100",
            "200",
        ),
        (
            "i64",
            ScVal::I64(-100),
            ScVal::I64(-201),
            ScVal::I64(1),
            ScVal::U64(0),
            "-200",
            "0",
        ),
        (
            "u128",
            ScVal::U128(UInt128Parts { hi: 0, lo: 50 }),
            ScVal::U128(UInt128Parts { hi: 0, lo: 49 }),
            ScVal::U128(UInt128Parts { hi: 0, lo: 101 }),
            ScVal::I128(Int128Parts { hi: 0, lo: 50 }),
            "50",
            "100",
        ),
        (
            "i128",
            ScVal::I128(Int128Parts {
                hi: -1,
                lo: u64::MAX,
            }), // -1
            ScVal::I128(Int128Parts {
                hi: -1,
                lo: u64::MAX - 10,
            }), // -11
            ScVal::I128(Int128Parts { hi: 0, lo: 11 }),
            ScVal::U128(UInt128Parts { hi: 0, lo: 1 }),
            "-10",
            "10",
        ),
    ];

    for (ty, valid_val, below_val, above_val, wrong_type, min, max) in cases {
        let policy = Policy::from_json(
            &json!({
                "schema_version": 1,
                "rules": [{
                    "id": "bound",
                    "condition": {
                        "type": "arg_bounds",
                        "path": [],
                        "arg_index": 0,
                        "value_type": ty,
                        "min": min,
                        "max": max
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();

        assert!(
            policy
                .evaluate(&single_call_entry(valid_val))
                .unwrap()
                .is_empty(),
            "expected pass for {ty}"
        );
        assert_eq!(
            policy
                .evaluate(&single_call_entry(below_val))
                .unwrap()
                .len(),
            1,
            "expected below-min fail for {ty}"
        );
        assert_eq!(
            policy
                .evaluate(&single_call_entry(above_val))
                .unwrap()
                .len(),
            1,
            "expected above-max fail for {ty}"
        );
        let wrong_findings = policy.evaluate(&single_call_entry(wrong_type)).unwrap();
        assert_eq!(wrong_findings.len(), 1, "expected type mismatch for {ty}");
        assert!(wrong_findings[0].message.contains("unexpected ScVal type"));
    }
}

#[test]
fn deterministic_fuzz_mutations_never_panic_and_never_pass_flagship_policy() {
    let policy = Policy::from_json(POLICY_JSON).unwrap();
    let valid_bytes = XdrAuthDecoder::encode_entry_bytes(&flagship_entry()).unwrap();
    let mut state: u64 = 0x5EED_CAFE_1234_5678;
    let next_u64 = |s: &mut u64| -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    };

    // 1. Single-byte mutations across the payload (skipping nonce/expiry bytes that aren't constrained by policy)
    // Verify that any mutation that changes the invocation tree fails policy or fails XDR decode, and never panics.
    for _ in 0..128 {
        let mut mutated = valid_bytes.clone();
        // Mutate in the invocation portion (bytes 64..len)
        let idx = 64 + (next_u64(&mut state) as usize % (mutated.len() - 64));
        let mask = ((next_u64(&mut state) % 255) as u8).max(1);
        mutated[idx] ^= mask;
        let b64 = base64_encode(&mutated);
        if let Ok(decoded) = XdrAuthDecoder::decode_entry_base64(&b64) {
            if let Ok(findings) = policy.evaluate(&decoded) {
                assert!(
                    !findings.is_empty(),
                    "mutated invocation byte at offset {idx} unexpectedly passed flagship policy"
                );
            }
        }
    }

    // 2. Truncations and trailing garbage bytes never decode cleanly
    for cut in [1usize, 4, 16, valid_bytes.len() / 2, valid_bytes.len() - 1] {
        let b64 = base64_encode(&valid_bytes[..cut]);
        assert!(XdrAuthDecoder::decode_entry_base64(&b64).is_err());
    }
    let mut with_trailing = valid_bytes.clone();
    with_trailing.extend_from_slice(&[0, 0, 0, 1]);
    assert!(XdrAuthDecoder::decode_entry_base64(&base64_encode(&with_trailing)).is_err());

    // 3. Random garbage buffers never panic and never pass
    for _ in 0..128 {
        let len = (next_u64(&mut state) as usize % 256) + 1;
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push((next_u64(&mut state) & 0xFF) as u8);
        }
        let b64 = base64_encode(&buf);
        if let Ok(decoded) = XdrAuthDecoder::decode_entry_base64(&b64) {
            if let Ok(findings) = policy.evaluate(&decoded) {
                assert!(!findings.is_empty());
            }
        }
    }
}

#[test]
fn excessive_invocation_nesting_exceeds_xdr_depth_limit() {
    let mut node = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(
                [1; 32],
            ))),
            function_name: ScSymbol("f".try_into().unwrap()),
            args: Default::default(),
        }),
        sub_invocations: Default::default(),
    };
    for _ in 0..70 {
        node = SorobanAuthorizedInvocation {
            function: node.function.clone(),
            sub_invocations: vec![node].try_into().unwrap(),
        };
    }
    let deep_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: node,
    };
    let unlimited_b64 = deep_entry
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap();
    let err = XdrAuthDecoder::decode_entry_base64(&unlimited_b64).unwrap_err();
    assert_eq!(err.status(), "input_limit_exceeded");
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
