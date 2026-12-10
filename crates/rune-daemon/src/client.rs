use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::auth::AuthToken;
#[cfg(windows)]
use crate::ipc::is_named_pipe;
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
        #[cfg(windows)]
        if is_named_pipe(&self.addr) {
            return tokio::net::windows::named_pipe::ClientOptions::new()
                .open(&self.addr)
                .is_ok();
        }

        TcpStream::connect(&self.addr).await.is_ok()
    }

    pub async fn send_request(&self, request: &DaemonRequest) -> Result<DaemonResponse, String> {
        #[cfg(windows)]
        if is_named_pipe(&self.addr) {
            let client = connect_named_pipe(&self.addr)
                .await
                .map_err(|e| format!("Could not open named pipe at {}: {}", self.addr, e))?;
            return self.send_request_on_stream(client, request).await;
        }

        let stream = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| format!("Could not connect to rune daemon at {}: {}", self.addr, e))?;
        self.send_request_on_stream(stream, request).await
    }

    async fn send_request_on_stream<S>(
        &self,
        stream: S,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse, String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let (reader, mut writer) = tokio::io::split(stream);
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

#[cfg(windows)]
async fn connect_named_pipe(
    pipe_name: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use std::time::Duration;
    use tokio::net::windows::named_pipe::ClientOptions;

    for i in 0..5 {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(231) => {
                // ERROR_PIPE_BUSY: retry after backoff
                tokio::time::sleep(Duration::from_millis(15 * (i + 1))).await;
            }
            Err(e) => return Err(e),
        }
    }
    ClientOptions::new().open(pipe_name)
}
