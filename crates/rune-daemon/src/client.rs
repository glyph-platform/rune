use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::auth::AuthToken;
use crate::ipc::{DaemonRequest, DaemonResponse, IpcRequest};

#[derive(Clone, Debug)]
pub struct DaemonClient {
    addr: String,
    auth_token: AuthToken,
}

impl DaemonClient {
    pub fn new(addr: impl Into<String>, auth_token: AuthToken) -> Self {
        Self {
            addr: addr.into(),
            auth_token,
        }
    }

    pub fn auth_token(&self) -> &AuthToken {
        &self.auth_token
    }

    pub async fn is_running(&self) -> bool {
        TcpStream::connect(&self.addr).await.is_ok()
    }

    pub async fn send_request(&self, request: &DaemonRequest) -> Result<DaemonResponse, String> {
        let stream = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| format!("Could not connect to rune daemon at {}: {}", self.addr, e))?;

        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        let ipc_req = IpcRequest {
            token: self.auth_token.as_str().to_string(),
            request: request.clone(),
        };

        let mut json =
            serde_json::to_string(&ipc_req).map_err(|e| format!("Serialization error: {}", e))?;
        json.push('\n');

        writer
            .write_all(json.as_bytes())
            .await
            .map_err(|e| format!("Write error: {}", e))?;
        writer
            .flush()
            .await
            .map_err(|e| format!("Flush error: {}", e))?;

        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Read error: {}", e))?;

        if line.trim().is_empty() {
            return Err("Daemon returned empty response".into());
        }

        let resp: DaemonResponse = serde_json::from_str(line.trim())
            .map_err(|e| format!("Deserialization error (got {:?}): {}", line, e))?;

        Ok(resp)
    }
}
