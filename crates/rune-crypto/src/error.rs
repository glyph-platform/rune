use thiserror::Error;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("invalid signature")]
    Signature,

    #[error("invalid public key")]
    PublicKey,

    #[error("replay detected for nonce {0:?}")]
    ReplayDetected([u8; 16]),

    #[error("timestamp skew: message timestamp {0}ms vs current time {1}ms")]
    TimestampSkew(u64, u64),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("crypto error: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
