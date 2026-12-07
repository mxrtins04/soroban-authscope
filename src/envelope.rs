use serde::Serialize;
use stellar_xdr::{
    FeeBumpTransactionInnerTx, OperationBody, SorobanAuthorizationEntry, TransactionEnvelope,
    TransactionV1Envelope,
};

use crate::policy::{Finding, Policy, Unsupported};
use crate::xdr_decoder::XdrAuthDecoder;

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("unsupported transaction envelope: {0}")]
    UnsupportedEnvelope(&'static str),
    #[error("cannot re-encode extracted XDR: {0}")]
    EncodeError(#[from] stellar_xdr::Error),
}

impl EnvelopeError {
    pub fn status(&self) -> &'static str {
        match self {
            Self::UnsupportedEnvelope(_) => "unsupported_envelope",
            Self::EncodeError(_) => "report_error",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractedAuthEntry {
    pub operation_index: usize,
    pub entry_index: usize,
    pub entry_xdr_sha256: String,
    pub entry_xdr_base64: String,
    pub entry: SorobanAuthorizationEntry,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopeAuthSet {
    pub envelope_kind: &'static str,
    pub fee_bump: bool,
    pub envelope_xdr_sha256: String,
    pub operation_count: usize,
    pub soroban_operation_indices: Vec<usize>,
    pub non_soroban_operation_indices: Vec<usize>,
    pub entries: Vec<ExtractedAuthEntry>,
}

#[derive(Debug, Serialize)]
pub struct EntryEvaluation<'a> {
    pub operation_index: usize,
    pub entry_index: usize,
    pub entry_xdr_sha256: &'a str,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_path: Option<Vec<usize>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_message: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EnvelopeEvaluation<'a> {
    pub envelope_kind: &'static str,
    pub fee_bump: bool,
    pub envelope_xdr_sha256: &'a str,
    pub operation_count: usize,
    pub non_soroban_operation_indices: &'a [usize],
    pub entry_count: usize,
    pub status: &'static str,
    pub entries: Vec<EntryEvaluation<'a>>,
}

impl EnvelopeAuthSet {
    /// Extracts all `SorobanAuthorizationEntry` items from `InvokeHostFunction` operations
    /// in a `TransactionEnvelope` (supporting `Tx` v1 and `TxFeeBump` wrapping `Tx` v1).
    pub fn extract(envelope: &TransactionEnvelope) -> Result<Self, EnvelopeError> {
        let (envelope_kind, fee_bump, inner_tx): (&'static str, bool, &TransactionV1Envelope) =
            match envelope {
                TransactionEnvelope::Tx(v1) => ("tx_v1", false, v1),
                TransactionEnvelope::TxFeeBump(fee_bump) => {
                    let FeeBumpTransactionInnerTx::Tx(v1) = &fee_bump.tx.inner_tx;
                    ("tx_fee_bump", true, v1)
                }
                TransactionEnvelope::TxV0(_) => {
                    return Err(EnvelopeError::UnsupportedEnvelope(
                        "TxV0 envelopes cannot carry Soroban InvokeHostFunction operations",
                    ));
                }
            };

        let envelope_xdr_sha256 = XdrAuthDecoder::envelope_sha256_hex(envelope)?;
        let ops = inner_tx.tx.operations.as_slice();
        let mut soroban_operation_indices = Vec::new();
        let mut non_soroban_operation_indices = Vec::new();
        let mut entries = Vec::new();

        for (operation_index, op) in ops.iter().enumerate() {
            match &op.body {
                OperationBody::InvokeHostFunction(invoke) => {
                    soroban_operation_indices.push(operation_index);
                    for (entry_index, entry) in invoke.auth.iter().enumerate() {
                        entries.push(ExtractedAuthEntry {
                            operation_index,
                            entry_index,
                            entry_xdr_sha256: XdrAuthDecoder::entry_sha256_hex(entry)?,
                            entry_xdr_base64: XdrAuthDecoder::encode_entry_base64(entry)?,
                            entry: entry.clone(),
                        });
                    }
                }
                _ => {
                    non_soroban_operation_indices.push(operation_index);
                }
            }
        }

        Ok(Self {
            envelope_kind,
            fee_bump,
            envelope_xdr_sha256,
            operation_count: ops.len(),
            soroban_operation_indices,
            non_soroban_operation_indices,
            entries,
        })
    }

    /// Evaluates every extracted authorization entry in the envelope against `policy`.
    ///
    /// By default (`allow_non_soroban = false`), any non-`InvokeHostFunction` operation in the
    /// transaction causes an `unexpected_non_soroban_operations` failure so classic operations
    /// cannot be smuggled alongside an approved Soroban auth entry.
    pub fn evaluate<'a>(
        &'a self,
        policy: &'a Policy,
        allow_non_soroban: bool,
    ) -> (u8, EnvelopeEvaluation<'a>) {
        if !allow_non_soroban && !self.non_soroban_operation_indices.is_empty() {
            return (
                2,
                EnvelopeEvaluation {
                    envelope_kind: self.envelope_kind,
                    fee_bump: self.fee_bump,
                    envelope_xdr_sha256: &self.envelope_xdr_sha256,
                    operation_count: self.operation_count,
                    non_soroban_operation_indices: &self.non_soroban_operation_indices,
                    entry_count: self.entries.len(),
                    status: "unexpected_non_soroban_operations",
                    entries: Vec::new(),
                },
            );
        }

        if self.entries.is_empty() {
            return (
                1,
                EnvelopeEvaluation {
                    envelope_kind: self.envelope_kind,
                    fee_bump: self.fee_bump,
                    envelope_xdr_sha256: &self.envelope_xdr_sha256,
                    operation_count: self.operation_count,
                    non_soroban_operation_indices: &self.non_soroban_operation_indices,
                    entry_count: 0,
                    status: "empty_auth_set",
                    entries: Vec::new(),
                },
            );
        }

        let mut results = Vec::with_capacity(self.entries.len());
        let mut any_unsupported = false;
        let mut any_failed = false;

        for item in &self.entries {
            match policy.evaluate(&item.entry) {
                Ok(findings) if findings.is_empty() => {
                    results.push(EntryEvaluation {
                        operation_index: item.operation_index,
                        entry_index: item.entry_index,
                        entry_xdr_sha256: &item.entry_xdr_sha256,
                        status: "policy_pass",
                        findings: Vec::new(),
                        unsupported_path: None,
                        unsupported_message: None,
                    });
                }
                Ok(findings) => {
                    any_failed = true;
                    results.push(EntryEvaluation {
                        operation_index: item.operation_index,
                        entry_index: item.entry_index,
                        entry_xdr_sha256: &item.entry_xdr_sha256,
                        status: "policy_fail",
                        findings,
                        unsupported_path: None,
                        unsupported_message: None,
                    });
                }
                Err(Unsupported { path, reason }) => {
                    any_unsupported = true;
                    results.push(EntryEvaluation {
                        operation_index: item.operation_index,
                        entry_index: item.entry_index,
                        entry_xdr_sha256: &item.entry_xdr_sha256,
                        status: "unsupported_policy_input",
                        findings: Vec::new(),
                        unsupported_path: Some(path.clone()),
                        unsupported_message: Some(Unsupported { path, reason }.to_string()),
                    });
                }
            }
        }

        let (code, status) = if any_unsupported {
            (1, "unsupported_policy_input")
        } else if any_failed {
            (2, "policy_fail")
        } else {
            (0, "policy_pass")
        };

        (
            code,
            EnvelopeEvaluation {
                envelope_kind: self.envelope_kind,
                fee_bump: self.fee_bump,
                envelope_xdr_sha256: &self.envelope_xdr_sha256,
                operation_count: self.operation_count,
                non_soroban_operation_indices: &self.non_soroban_operation_indices,
                entry_count: self.entries.len(),
                status,
                entries: results,
            },
        )
    }
}
