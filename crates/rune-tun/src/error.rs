use thiserror::Error;

#[derive(Error, Debug)]
pub enum TunError {
    #[error("TUN I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TUN device creation failed: {0}")]
    Creation(String),

    #[error("driver not available or privilege required: {0}")]
    DriverUnavailable(String),

    #[error("unsupported platform or configuration: {0}")]
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, TunError>;
