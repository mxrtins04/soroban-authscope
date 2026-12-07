//! Signing-boundary trust helpers for wallet and relayer integrations.
//!
//! AuthScope does **not** hold signing keys or perform cryptographic signing itself.
//! Instead, a consuming wallet or relayer evaluates untrusted authorization XDR against
//! an application [`Policy`], receives a [`BoundEntryDecision`] or [`BoundEnvelopeDecision`]
//! containing the canonical XDR SHA-256 digest, and must verify that the exact bytes passed
//! to its signer match that digest before signing or submitting.

use sha2::{Digest, Sha256};
use stellar_xdr::{SorobanAuthorizationEntry, TransactionEnvelope};

use crate::envelope::{EnvelopeAuthSet, EnvelopeError};
use crate::policy::{Policy, Unsupported};
use crate::xdr_decoder::{DecodeError, XdrAuthDecoder};

#[derive(Debug, thiserror::Error)]
pub enum SigningGateError {
    #[error("failed to decode XDR input: {0}")]
    Decode(#[from] DecodeError),
    #[error("failed to extract envelope auth set: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("failed to serialize canonical XDR: {0}")]
    Encode(#[from] stellar_xdr::Error),
    #[error("unsupported authorization construct: {0}")]
    Unsupported(#[from] Unsupported),
    #[error("policy rejected input with {finding_count} finding(s)")]
    PolicyRejected { finding_count: usize },
    #[error("envelope rejected with status {status}")]
    EnvelopeRejected { status: &'static str },
    #[error("signing boundary digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
}

/// A policy-approved standalone `SorobanAuthorizationEntry` bound to its canonical XDR bytes
/// and SHA-256 digest.
#[derive(Debug, Clone)]
pub struct BoundEntryDecision {
    pub entry: SorobanAuthorizationEntry,
    pub entry_xdr_sha256: String,
    pub canonical_xdr_bytes: Vec<u8>,
}

impl BoundEntryDecision {
    /// Verifies that the exact canonical XDR bytes the caller is about to sign match
    /// the digest established during policy evaluation. Fails closed on any mismatch.
    pub fn verify_signing_bytes(&self, candidate_xdr_bytes: &[u8]) -> Result<(), SigningGateError> {
        let actual = hex::encode(Sha256::digest(candidate_xdr_bytes));
        if actual != self.entry_xdr_sha256 {
            return Err(SigningGateError::DigestMismatch {
                expected: self.entry_xdr_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Convenience wrapper for callers holding base64 XDR at the signing boundary.
    /// Decodes to canonical XDR bytes first, then compares the SHA-256 digest.
    pub fn verify_signing_base64(&self, candidate_b64: &str) -> Result<(), SigningGateError> {
        let entry = XdrAuthDecoder::decode_entry_base64(candidate_b64)?;
        let actual = XdrAuthDecoder::entry_sha256_hex(&entry)?;
        if actual != self.entry_xdr_sha256 {
            return Err(SigningGateError::DigestMismatch {
                expected: self.entry_xdr_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }
}

/// Identifies one policy-approved authorization entry within a parent `TransactionEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundEnvelopeEntry {
    pub operation_index: usize,
    pub entry_index: usize,
    pub entry_xdr_sha256: String,
}

/// A policy-approved `TransactionEnvelope` bound to its canonical envelope SHA-256 digest
/// and the ordered list of checked `(operation_index, entry_index, entry_xdr_sha256)` items.
#[derive(Debug, Clone)]
pub struct BoundEnvelopeDecision {
    pub envelope: TransactionEnvelope,
    pub envelope_xdr_sha256: String,
    pub canonical_xdr_bytes: Vec<u8>,
    pub entries: Vec<BoundEnvelopeEntry>,
}

impl BoundEnvelopeDecision {
    /// Verifies that the exact canonical XDR bytes of the `TransactionEnvelope` about to be
    /// signed or submitted match the digest established during policy evaluation.
    pub fn verify_signing_bytes(&self, candidate_xdr_bytes: &[u8]) -> Result<(), SigningGateError> {
        let actual = hex::encode(Sha256::digest(candidate_xdr_bytes));
        if actual != self.envelope_xdr_sha256 {
            return Err(SigningGateError::DigestMismatch {
                expected: self.envelope_xdr_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Verifies that a specific `(operation_index, entry_index)` entry digest matches
    /// the checked entry bound to this parent envelope.
    pub fn verify_entry_at(
        &self,
        operation_index: usize,
        entry_index: usize,
        candidate_entry_b64: &str,
    ) -> Result<(), SigningGateError> {
        let expected = self
            .entries
            .iter()
            .find(|item| item.operation_index == operation_index && item.entry_index == entry_index)
            .map(|item| item.entry_xdr_sha256.as_str())
            .ok_or(SigningGateError::EnvelopeRejected {
                status: "missing_bound_entry_slot",
            })?;
        let entry = XdrAuthDecoder::decode_entry_base64(candidate_entry_b64)?;
        let actual = XdrAuthDecoder::entry_sha256_hex(&entry)?;
        if actual != expected {
            return Err(SigningGateError::DigestMismatch {
                expected: expected.to_string(),
                actual,
            });
        }
        Ok(())
    }
}

/// Fail-closed pre-signing gate that evaluates untrusted authorization XDR against a [`Policy`]
/// and returns a digest-bound decision only on `policy_pass`.
pub struct SigningGate;

impl SigningGate {
    /// Decodes and evaluates a standalone `SorobanAuthorizationEntry` base64 XDR payload.
    /// Returns [`BoundEntryDecision`] only when all policy rules pass with zero findings.
    pub fn evaluate_entry_base64(
        entry_b64: &str,
        policy: &Policy,
    ) -> Result<BoundEntryDecision, SigningGateError> {
        let entry = XdrAuthDecoder::decode_entry_base64(entry_b64)?;
        let findings = policy.evaluate(&entry)?;
        if !findings.is_empty() {
            return Err(SigningGateError::PolicyRejected {
                finding_count: findings.len(),
            });
        }
        let canonical_xdr_bytes = XdrAuthDecoder::encode_entry_bytes(&entry)?;
        let entry_xdr_sha256 = hex::encode(Sha256::digest(&canonical_xdr_bytes));
        Ok(BoundEntryDecision {
            entry,
            entry_xdr_sha256,
            canonical_xdr_bytes,
        })
    }

    /// Decodes, extracts, and evaluates all Soroban authorization entries in a
    /// `TransactionEnvelope` base64 XDR payload. Returns [`BoundEnvelopeDecision`] only when
    /// the entire envelope passes policy evaluation.
    pub fn evaluate_envelope_base64(
        envelope_b64: &str,
        policy: &Policy,
        allow_non_soroban: bool,
    ) -> Result<BoundEnvelopeDecision, SigningGateError> {
        let envelope = XdrAuthDecoder::decode_envelope_base64(envelope_b64)?;
        let auth_set = EnvelopeAuthSet::extract(&envelope)?;
        let (code, evaluation) = auth_set.evaluate(policy, allow_non_soroban);
        if code != 0 || evaluation.status != "policy_pass" {
            return Err(SigningGateError::EnvelopeRejected {
                status: evaluation.status,
            });
        }
        let canonical_xdr_bytes = XdrAuthDecoder::encode_envelope_bytes(&envelope)?;
        let envelope_xdr_sha256 = hex::encode(Sha256::digest(&canonical_xdr_bytes));
        let entries = auth_set
            .entries
            .into_iter()
            .map(|item| BoundEnvelopeEntry {
                operation_index: item.operation_index,
                entry_index: item.entry_index,
                entry_xdr_sha256: item.entry_xdr_sha256,
            })
            .collect();
        Ok(BoundEnvelopeDecision {
            envelope,
            envelope_xdr_sha256,
            canonical_xdr_bytes,
            entries,
        })
    }
}
