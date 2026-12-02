use stellar_xdr::{Error, Limits, ReadXdr, SorobanAuthorizationEntry, WriteXdr};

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
}

impl DecodeError {
    pub fn status(&self) -> &'static str {
        match self {
            Self::Empty => "empty_input",
            Self::InputTooLarge | Self::XdrLimit(_) => "input_limit_exceeded",
            Self::InvalidOrUnsupportedXdr(_) => "invalid_or_unsupported_xdr",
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
}
