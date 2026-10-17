use iroh_p2p_core::P2pError as CryptoError;
use rune_protocol::ProtocolError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum NetError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("failed to connect to peer: {0}")]
    Connect(String),

    #[error("failed to send datagram: {0}")]
    Datagram(String),

    #[error("stream error: {0}")]
    Stream(String),

    #[error("endpoint closed or shut down")]
    Closed,

    #[error("endpoint bind error: {0}")]
    Bind(#[from] iroh::endpoint::BindError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("network error: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, NetError>;
