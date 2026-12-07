//! Isolated prototype decorator mirroring the `StellarSignTrait::sign_xdr_transaction`
//! boundary inspected in `OpenZeppelin/openzeppelin-relayer@668fb11e`
//! (`src/services/signer/stellar/mod.rs`).
//!
//! This is an isolated prototype test inside `soroban-authscope`; it does not depend on
//! or claim upstream integration with `openzeppelin-relayer`.

use std::sync::atomic::{AtomicUsize, Ordering};

use soroban_authscope::{policy::Policy, SigningGate, SigningGateError, XdrAuthDecoder};
use stellar_xdr::{
    FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
    FeeBumpTransactionInnerTx, MuxedAccount, TransactionEnvelope, Uint256,
};

const VALID_TX_B64: &str = include_str!("../examples/flagship/router-swap-tx.xdr.b64");
const SMUGGLED_TX_B64: &str = include_str!("../examples/flagship/smuggled-payment-tx.xdr.b64");
const POLICY_JSON: &str = include_str!("../examples/flagship/policy.json");

/// Minimal trait matching `openzeppelin-relayer`'s `StellarSignTrait::sign_xdr_transaction`.
trait RelayerXdrSigner {
    fn sign_xdr_transaction(
        &self,
        unsigned_xdr: &str,
        network_passphrase: &str,
    ) -> Result<String, String>;
}

/// Instrumented inner signer counting every invocation.
struct CountingSigner {
    calls: AtomicUsize,
}

impl CountingSigner {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl RelayerXdrSigner for CountingSigner {
    fn sign_xdr_transaction(
        &self,
        unsigned_xdr: &str,
        network_passphrase: &str,
    ) -> Result<String, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(format!(
            "signed:{}:{}",
            network_passphrase.len(),
            unsigned_xdr.len()
        ))
    }
}

/// Decorator wrapping any `RelayerXdrSigner` with AuthScope's fail-closed `SigningGate`.
struct PolicyGatedRelayerSigner<S> {
    inner: S,
    policy: Policy,
}

impl<S: RelayerXdrSigner> PolicyGatedRelayerSigner<S> {
    fn sign_gated(
        &self,
        unsigned_xdr: &str,
        network_passphrase: &str,
    ) -> Result<(String, String), SigningGateError> {
        // 1. Evaluate complete TransactionEnvelope auth set and bind canonical SHA-256 digest
        let bound = SigningGate::evaluate_envelope_base64(unsigned_xdr, &self.policy, false)?;
        // 2. Re-encode canonical XDR from the verified bound object and confirm digest match
        let canonical_bytes = XdrAuthDecoder::encode_envelope_bytes(&bound.envelope)?;
        bound.verify_signing_bytes(&canonical_bytes)?;
        let canonical_b64 = XdrAuthDecoder::encode_envelope_base64(&bound.envelope)?;
        // 3. Forward only the exact verified canonical envelope to the inner signer
        let receipt = self
            .inner
            .sign_xdr_transaction(&canonical_b64, network_passphrase)
            .map_err(|_| SigningGateError::EnvelopeRejected {
                status: "inner_signer_error",
            })?;
        Ok((bound.envelope_xdr_sha256, receipt))
    }
}

#[test]
fn relayer_signer_decorator_allows_valid_v1_and_feebump_and_blocks_smuggled_ops() {
    let policy = Policy::from_json(POLICY_JSON).unwrap();
    let gated = PolicyGatedRelayerSigner {
        inner: CountingSigner::new(),
        policy,
    };
    let passphrase = "Test SDF Network ; September 2015";

    // 1. Valid TxV1 passes and invokes inner signer once
    let (digest_v1, receipt_v1) = gated.sign_gated(VALID_TX_B64, passphrase).unwrap();
    assert_eq!(digest_v1.len(), 64);
    assert!(receipt_v1.starts_with("signed:"));
    assert_eq!(gated.inner.call_count(), 1);

    // 2. Valid TxFeeBump wrapping the same TxV1 unwraps cleanly and invokes inner signer
    let TransactionEnvelope::Tx(inner_v1) =
        XdrAuthDecoder::decode_envelope_base64(VALID_TX_B64).unwrap()
    else {
        panic!("expected TxV1");
    };
    let fee_bump = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
        tx: FeeBumpTransaction {
            fee_source: MuxedAccount::Ed25519(Uint256([9; 32])),
            fee: 10_000,
            inner_tx: FeeBumpTransactionInnerTx::Tx(inner_v1),
            ext: FeeBumpTransactionExt::V0,
        },
        signatures: Default::default(),
    });
    let fee_bump_b64 = XdrAuthDecoder::encode_envelope_base64(&fee_bump).unwrap();
    let (digest_fb, _) = gated.sign_gated(&fee_bump_b64, passphrase).unwrap();
    assert_ne!(digest_fb, digest_v1);
    assert_eq!(gated.inner.call_count(), 2);

    // 3. Smuggled classic Payment op is blocked BEFORE inner signer (call_count stays 2)
    let err = gated.sign_gated(SMUGGLED_TX_B64, passphrase).unwrap_err();
    assert!(matches!(
        err,
        SigningGateError::EnvelopeRejected {
            status: "unexpected_non_soroban_operations"
        }
    ));
    assert_eq!(gated.inner.call_count(), 2);

    // 4. Malformed XDR is blocked BEFORE inner signer (call_count stays 2)
    let err = gated.sign_gated("!!!", passphrase).unwrap_err();
    assert!(matches!(err, SigningGateError::Decode(_)));
    assert_eq!(gated.inner.call_count(), 2);
}
