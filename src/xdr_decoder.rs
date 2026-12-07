use sha2::{Digest, Sha256};
use stellar_xdr::{
    Error, Limits, ReadXdr, SorobanAuthorizationEntry, TransactionEnvelope, WriteXdr,
};

pub const MAX_INPUT_BYTES: usize = 256 * 1024;
const MAX_XDR_DEPTH: u32 = 64;

pub(crate) fn xdr_limits() -> Limits {
    Limits {
        depth: MAX_XDR_DEPTH,
        len: MAX_INPUT_BYTES,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("authorization entry is empty")]
    Empty,
    #[error("input exceeds {MAX_INPUT_BYTES} bytes")]
    InputTooLarge,
    #[error("XDR exceeds the decoding limits: {0}")]
    XdrLimit(Error),
    #[error("cannot decode a SorobanAuthorizationEntry with stellar-xdr 28: {0}; check the encoding, entry type and protocol version")]
    InvalidOrUnsupportedXdr(Error),
    #[error("cannot decode a TransactionEnvelope with stellar-xdr 28: {0}; check the encoding, envelope type and protocol version")]
    InvalidOrUnsupportedEnvelope(Error),
}

impl DecodeError {
    pub fn status(&self) -> &'static str {
        match self {
            Self::Empty => "empty_input",
            Self::InputTooLarge | Self::XdrLimit(_) => "input_limit_exceeded",
            Self::InvalidOrUnsupportedXdr(_) | Self::InvalidOrUnsupportedEnvelope(_) => {
                "invalid_or_unsupported_xdr"
            }
        }
    }
}

pub struct XdrAuthDecoder;

impl XdrAuthDecoder {
    pub fn decode_entry_base64(input: &str) -> Result<SorobanAuthorizationEntry, DecodeError> {
        if input.len() > MAX_INPUT_BYTES {
            return Err(DecodeError::InputTooLarge);
        }
        let input = input.trim();
        if input.is_empty() {
            return Err(DecodeError::Empty);
        }
        SorobanAuthorizationEntry::from_xdr_base64(input, xdr_limits()).map_err(|error| match error
        {
            Error::DepthLimitExceeded | Error::LengthLimitExceeded => DecodeError::XdrLimit(error),
            _ => DecodeError::InvalidOrUnsupportedXdr(error),
        })
    }

    pub fn encode_entry_base64(entry: &SorobanAuthorizationEntry) -> Result<String, Error> {
        entry.to_xdr_base64(xdr_limits())
    }

    /// Serializes a `SorobanAuthorizationEntry` to canonical XDR bytes under the configured limits.
    pub fn encode_entry_bytes(entry: &SorobanAuthorizationEntry) -> Result<Vec<u8>, Error> {
        entry.to_xdr(xdr_limits())
    }

    /// Computes the lowercase hex SHA-256 digest of the canonical XDR bytes for an authorization entry.
    pub fn entry_sha256_hex(entry: &SorobanAuthorizationEntry) -> Result<String, Error> {
        let bytes = Self::encode_entry_bytes(entry)?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    /// Decodes a base64-encoded Stellar `TransactionEnvelope` under the same size and depth limits.
    pub fn decode_envelope_base64(input: &str) -> Result<TransactionEnvelope, DecodeError> {
        if input.len() > MAX_INPUT_BYTES {
            return Err(DecodeError::InputTooLarge);
        }
        let input = input.trim();
        if input.is_empty() {
            return Err(DecodeError::Empty);
        }
        TransactionEnvelope::from_xdr_base64(input, xdr_limits()).map_err(|error| match error {
            Error::DepthLimitExceeded | Error::LengthLimitExceeded => DecodeError::XdrLimit(error),
            _ => DecodeError::InvalidOrUnsupportedEnvelope(error),
        })
    }

    /// Encodes a `TransactionEnvelope` to canonical base64 XDR.
    pub fn encode_envelope_base64(envelope: &TransactionEnvelope) -> Result<String, Error> {
        envelope.to_xdr_base64(xdr_limits())
    }

    /// Serializes a `TransactionEnvelope` to canonical XDR bytes under the configured limits.
    pub fn encode_envelope_bytes(envelope: &TransactionEnvelope) -> Result<Vec<u8>, Error> {
        envelope.to_xdr(xdr_limits())
    }

    /// Computes the lowercase hex SHA-256 digest of the canonical XDR bytes for a `TransactionEnvelope`.
    pub fn envelope_sha256_hex(envelope: &TransactionEnvelope) -> Result<String, Error> {
        let bytes = Self::encode_envelope_bytes(envelope)?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}
