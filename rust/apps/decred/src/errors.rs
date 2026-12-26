use alloc::string::{String, ToString};
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum DecredError {
    #[error("Invalid Decred request: {0}")]
    InvalidRequest(String),

    #[error("Unsupported Decred package version")]
    UnsupportedVersion,

    #[error("Unsupported Decred network")]
    UnsupportedNetwork,

    #[error("Transaction was built for a different wallet or account")]
    WrongWalletOrAccount,

    #[error("Key does not match script (refusing to sign)")]
    ScriptMismatch,

    #[error("Failed to derive Decred address: {0}")]
    GenerateAddressError(String),

    #[error("Failed to sign Decred payload: {0}")]
    SigningError(String),

    #[error("Decred CBOR codec error: {0}")]
    CborError(String),
}

pub type Result<T> = core::result::Result<T, DecredError>;

impl From<dcr_rs::Error> for DecredError {
    fn from(err: dcr_rs::Error) -> Self {
        match err {
            dcr_rs::Error::UnsupportedVersion => DecredError::UnsupportedVersion,
            dcr_rs::Error::AccountMismatch => DecredError::WrongWalletOrAccount,
            dcr_rs::Error::ScriptMismatch => DecredError::ScriptMismatch,
            dcr_rs::Error::InvalidRequest(msg) => DecredError::InvalidRequest(msg.to_string()),
            dcr_rs::Error::Parse => DecredError::InvalidRequest("malformed Decred data".to_string()),
            dcr_rs::Error::Derivation
            | dcr_rs::Error::HardenedFromPublic
            | dcr_rs::Error::HardenedIndex => DecredError::GenerateAddressError(err.to_string()),
            dcr_rs::Error::Base58
            | dcr_rs::Error::BadChecksum
            | dcr_rs::Error::UnknownPrefix => DecredError::GenerateAddressError(err.to_string()),
            dcr_rs::Error::Encode | dcr_rs::Error::SigHashIndex => {
                DecredError::SigningError(err.to_string())
            }
            other => DecredError::InvalidRequest(other.to_string()),
        }
    }
}
