//! Minimal pre-signing policy-gate example for a Stellar/Soroban wallet or relayer.
//!
//! Run from the repository root:
//! ```bash
//! cargo run --locked --example signing_gate
//! ```

use soroban_authscope::{policy::Policy, SigningGate};

fn main() {
    let policy_json = include_str!("../examples/flagship/policy.json");
    let valid_entry_b64 = include_str!("../examples/flagship/router-swap.xdr.b64");
    let wrong_recipient_b64 = include_str!("../examples/flagship/wrong-recipient.xdr.b64");

    let policy = Policy::from_json(policy_json).expect("valid policy");

    // 1. Evaluate untrusted entry before signing and bind decision to canonical XDR SHA-256
    let bound = SigningGate::evaluate_entry_base64(valid_entry_b64, &policy)
        .expect("flagship entry passes policy");
    println!(
        "Approved entry_xdr_sha256={} ({} canonical XDR bytes)",
        bound.entry_xdr_sha256,
        bound.canonical_xdr_bytes.len()
    );

    // 2. At the signing boundary, verify the exact bytes passed to the signer match the digest
    bound
        .verify_signing_bytes(&bound.canonical_xdr_bytes)
        .expect("exact checked bytes match digest");
    println!("Signing boundary check: PASS (exact checked bytes match bound digest)");

    // 3. Swapping in a different entry at the signing boundary fails closed
    match bound.verify_signing_base64(wrong_recipient_b64) {
        Err(err) => println!("Signing boundary swap check: BLOCKED ({err})"),
        Ok(()) => panic!("expected signing boundary to reject swapped entry"),
    }
}
