use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\rune-ipc";
pub const DEFAULT_DAEMON_PORT: u16 = 48123;
pub const DEFAULT_DAEMON_ADDR: &str = "127.0.0.1:48123";

#[cfg(windows)]
pub const DEFAULT_IPC_TARGET: &str = DEFAULT_PIPE_NAME;

#[cfg(not(windows))]
pub const DEFAULT_IPC_TARGET: &str = DEFAULT_DAEMON_ADDR;

/// Checks whether the target endpoint address specifies a Windows Named Pipe.
pub fn is_named_pipe(target: &str) -> bool {
    #[cfg(windows)]
    {
        target.starts_with(r"\\.\pipe\") || target.starts_with(r"\\?\pipe\")
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        false
    }
}

/// Top-level IPC request envelope containing the auth token and command payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcRequest {
    pub token: String,
    pub request: DaemonRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum DaemonRequest {
    InitNetwork {
        name: String,
        cidr: String,
        use_mock_tun: bool,
    },
    JoinNetwork {
        ticket: String,
        hostname: String,
        use_mock_tun: bool,
    },
    Status,
    Peers,
    Down,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum DaemonResponse {
    InitResult {
        ticket: String,
        host_ip: String,
        cidr: String,
    },
    JoinResult {
        assigned_ip: String,
        subnet_prefix: u8,
        host_endpoint: String,
    },
    StatusResult {
        running: bool,
        role: String,
        virtual_ip: Option<String>,
        network_name: Option<String>,
        endpoint_id: String,
        peers_count: usize,
    },
    PeersResult {
        peers: Vec<PeerStatus>,
    },
    DownResult {
        success: bool,
    },
    Unauthorized {
        message: String,
    },
    Error {
        message: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerStatus {
    pub endpoint_id: String,
    pub virtual_ip: String,
    pub direct_addrs: Vec<SocketAddr>,
    pub hostname: String,
}
