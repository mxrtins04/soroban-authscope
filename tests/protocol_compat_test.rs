//! Protocol 28–30 XDR compatibility and fail-closed boundary tests.
//!
//! AuthScope pins `stellar-xdr 28.0.0` (matching `soroban-sdk 29.0.1`). These tests prove:
//! 1. Protocol 27–30 CAP-71 `AddressV2` and `AddressWithDelegates` decode and evaluate accurately.
//! 2. Non-account/non-contract `ScAddress` variants (`MuxedAccount`, `ClaimableBalance`,
//!    `LiquidityPool`) decode for inspection and fail closed under policy evaluation.
//! 3. Protocol 30 CAP-0084 `SC_ADDRESS_TYPE_MUXED_CONTRACT` (discriminant 5) wire bytes fail
//!    closed at decode time under the pinned `stellar-xdr 28.0.0` subset and can never produce
//!    `policy_pass`.

use serde_json::json;
use soroban_authscope::{policy::Policy, XdrAuthDecoder};
use stellar_xdr::{
    ClaimableBalanceId, ContractId, Hash, InvokeContractArgs, MuxedEd25519Account, PoolId,
    ScAddress, ScSymbol, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, Uint256,
};

fn base_entry() -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([2; 32]))),
                function_name: ScSymbol("transfer".try_into().unwrap()),
                args: Default::default(),
            }),
            sub_invocations: Default::default(),
        },
    }
}

fn permissive_depth_policy() -> Policy {
    Policy::from_json(
        &json!({
            "schema_version": 1,
            "rules": [
                { "id": "depth", "condition": { "type": "max_depth", "depth": 4 } }
            ]
        })
        .to_string(),
    )
    .unwrap()
}

#[test]
fn non_account_non_contract_sc_address_variants_fail_closed_in_policy() {
    let policy = permissive_depth_policy();
    let non_standard_addresses = [
        ScAddress::MuxedAccount(MuxedEd25519Account {
            id: 42,
            ed25519: Uint256([3; 32]),
        }),
        ScAddress::ClaimableBalance(ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([4; 32]))),
        ScAddress::LiquidityPool(PoolId(Hash([5; 32]))),
    ];

    for addr in non_standard_addresses {
        // 1. As credential address -> decodes cleanly, fails closed in policy evaluation
        let mut cred_entry = base_entry();
        cred_entry.credentials = SorobanCredentials::AddressV2(SorobanAddressCredentials {
            address: addr.clone(),
            nonce: 1,
            signature_expiration_ledger: 100,
            signature: ScVal::Void,
        });
        let b64 = XdrAuthDecoder::encode_entry_base64(&cred_entry).unwrap();
        let decoded = XdrAuthDecoder::decode_entry_base64(&b64).unwrap();
        let err = policy.evaluate(&decoded).unwrap_err();
        assert!(err
            .reason
            .contains("credential address other than account or contract"));

        // 2. As invocation target -> decodes cleanly, fails closed in policy evaluation
        let mut target_entry = base_entry();
        if let SorobanAuthorizedFunction::ContractFn(call) =
            &mut target_entry.root_invocation.function
        {
            call.contract_address = addr;
        }
        let b64 = XdrAuthDecoder::encode_entry_base64(&target_entry).unwrap();
        let decoded = XdrAuthDecoder::decode_entry_base64(&b64).unwrap();
        let err = policy.evaluate(&decoded).unwrap_err();
        assert!(err
            .reason
            .contains("invocation target other than a contract"));
    }
}

#[test]
fn protocol_30_cap0084_muxed_contract_wire_bytes_fail_closed() {
    // Manually construct wire XDR for a SorobanAuthorizationEntry whose root invocation
    // contains a Protocol 30 CAP-0084 SC_ADDRESS_TYPE_MUXED_CONTRACT (discriminant = 5):
    //   SorobanCredentials::SourceAccount (u32 = 0)
    //   SorobanAuthorizedFunction::ContractFn (u32 = 0)
    //   InvokeContractArgs:
    //     contract_address: ScAddress::MuxedContract (u32 = 5, 32-byte contract_id, u64 muxed_id)
    //     function_name: ScSymbol "transfer" (len = 8, bytes "transfer")
    //     args: VecM<ScVal> (len = 0)
    //   sub_invocations: VecM (len = 0)
    let mut wire = Vec::new();
    wire.extend_from_slice(&0u32.to_be_bytes()); // SourceAccount
    wire.extend_from_slice(&0u32.to_be_bytes()); // ContractFn
    wire.extend_from_slice(&5u32.to_be_bytes()); // SC_ADDRESS_TYPE_MUXED_CONTRACT (CAP-0084)
    wire.extend_from_slice(&[0xAB; 32]); // 32-byte contract hash
    wire.extend_from_slice(&999u64.to_be_bytes()); // 64-bit muxed ID
    wire.extend_from_slice(&8u32.to_be_bytes()); // symbol length
    wire.extend_from_slice(b"transfer"); // 8 bytes (already 4-byte aligned)
    wire.extend_from_slice(&0u32.to_be_bytes()); // 0 args
    wire.extend_from_slice(&0u32.to_be_bytes()); // 0 sub_invocations

    let b64 = base64_encode(&wire);
    let err = XdrAuthDecoder::decode_entry_base64(&b64).unwrap_err();
    assert_eq!(err.status(), "invalid_or_unsupported_xdr");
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
