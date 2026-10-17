use iroh_p2p_core::P2pError as CryptoError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ProtocolError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("bincode serialization error: {0}")]
    Bincode(#[from] bincode::Error),

    #[error("invalid ticket format: {0}")]
    TicketFormat(String),

    #[error("base32 decode error: {0}")]
    Base32Decode(#[from] data_encoding::DecodeError),

    #[error("stream frame error: {0}")]
    Framing(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, ProtocolError>;
