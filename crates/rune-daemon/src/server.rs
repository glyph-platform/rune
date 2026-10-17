use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::auth::AuthToken;
use crate::ipc::{DEFAULT_DAEMON_ADDR, DaemonRequest, DaemonResponse, IpcRequest};
use crate::state::DaemonState;

pub struct DaemonServer {
    state: Arc<Mutex<DaemonState>>,
    auth_token: AuthToken,
    cancel_token: CancellationToken,
}

impl DaemonServer {
    pub fn new(state: DaemonState, auth_token: AuthToken) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
            auth_token,
            cancel_token: CancellationToken::new(),
        }
    }

    pub async fn run(&self, bind_addr: Option<&str>) -> anyhow::Result<()> {
        let addr = bind_addr.unwrap_or(DEFAULT_DAEMON_ADDR);
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(%addr, "Rune daemon IPC server listening");

        let cancel = self.cancel_token.clone();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let (stream, peer_addr) = match res {
                        Ok(val) => val,
                        Err(e) => {
                            tracing::warn!(%e, "TCP accept error");
                            continue;
                        }
                    };
                    tracing::trace!(%peer_addr, "accepted IPC client connection");

                    let state = self.state.clone();
                    let auth_token = self.auth_token.clone();
                    tokio::spawn(async move {
                        let (reader, mut writer) = stream.into_split();
                        let mut reader = BufReader::new(reader);
                        let mut line = String::new();

                        while let Ok(n) = reader.read_line(&mut line).await {
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            if !trimmed.is_empty() {
                                let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
                                    Ok(ipc_req) => {
                                        if !auth_token.verify(&ipc_req.token) {
                                            tracing::warn!("Unauthorized IPC request: invalid auth token");
                                            DaemonResponse::Unauthorized {
                                                message: "Unauthorized: invalid or missing auth token".to_string(),
                                            }
                                        } else {
                                            handle_request(ipc_req.request, &state).await
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(%e, "Malformed IPC request or missing token");
                                        DaemonResponse::Unauthorized {
                                            message: format!("Malformed IPC request: {e}"),
                                        }
                                    }
                                };

                                if let Ok(mut json) = serde_json::to_string(&resp) {
                                    json.push('\n');
                                    let _ = writer.write_all(json.as_bytes()).await;
                                    let _ = writer.flush().await;
                                }
                            }
                            line.clear();
                        }
                    });
                }
            }
        }

        tracing::info!("Rune daemon server stopped");
        Ok(())
    }

    pub fn stop(&self) {
        self.cancel_token.cancel();
    }
}

async fn handle_request(req: DaemonRequest, state: &Arc<Mutex<DaemonState>>) -> DaemonResponse {
    let mut state = state.lock().await;
    match req {
        DaemonRequest::InitNetwork {
            name,
            cidr,
            use_mock_tun,
        } => match state.init_network(name, cidr, use_mock_tun).await {
            Ok(resp) => resp,
            Err(e) => DaemonResponse::Error { message: e },
        },
        DaemonRequest::JoinNetwork {
            ticket,
            hostname,
            use_mock_tun,
        } => match state.join_network(ticket, hostname, use_mock_tun).await {
            Ok(resp) => resp,
            Err(e) => DaemonResponse::Error { message: e },
        },
        DaemonRequest::Status => state.status(),
        DaemonRequest::Peers => state.peers(),
        DaemonRequest::Down => state.teardown(),
    }
}
