use iroh_p2p_core::{EndpointId, P2pError as CryptoError};
use rune_net::NetError;
use rune_protocol::ProtocolError;
use rune_tun::TunError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum CoreError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("network transport error: {0}")]
    Net(#[from] NetError),

    #[error("TUN error: {0}")]
    Tun(#[from] TunError),

    #[error("database error: {0}")]
    Database(String),

    #[error("IP pool exhausted: no free IP addresses in subnet {0}")]
    IpPoolExhausted(String),

    #[error("invalid CIDR subnet: {0}")]
    InvalidSubnet(String),

    #[error("routing error: {0}")]
    Routing(String),

    #[error("ingress anti-spoofing violation: packet src {0} is not allowed for peer {1}")]
    AntiSpoofing(std::net::Ipv4Addr, EndpointId),

    #[error("join rejected: {0}")]
    JoinRejected(String),

    #[error("core error: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
