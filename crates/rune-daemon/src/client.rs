use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::ipc::{DaemonRequest, DaemonResponse, DEFAULT_DAEMON_ADDR};

#[derive(Clone, Debug)]
pub struct DaemonClient {
    addr: String,
}

impl Default for DaemonClient {
    fn default() -> Self {
        Self::new(DEFAULT_DAEMON_ADDR)
    }
}

impl DaemonClient {
    pub fn new(addr: impl Into<String>) -> Self {
        Self { addr: addr.into() }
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

        let mut json = serde_json::to_string(request)
            .map_err(|e| format!("Serialization error: {}", e))?;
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
