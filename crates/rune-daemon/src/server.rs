use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::auth::AuthToken;
#[cfg(windows)]
use crate::ipc::is_named_pipe;
use crate::ipc::{DEFAULT_IPC_TARGET, DaemonRequest, DaemonResponse, IpcRequest};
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

    pub async fn run(&self, bind_target: Option<&str>) -> anyhow::Result<()> {
        let target = bind_target.unwrap_or(DEFAULT_IPC_TARGET);

        #[cfg(windows)]
        if is_named_pipe(target) {
            return self.run_named_pipe(target).await;
        }

        self.run_tcp(target).await
    }

    async fn run_tcp(&self, addr: &str) -> anyhow::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(%addr, "Rune daemon IPC server listening on TCP");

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
                    tracing::trace!(%peer_addr, "accepted TCP IPC client connection");

                    let state = self.state.clone();
                    let auth_token = self.auth_token.clone();
                    tokio::spawn(process_ipc_stream(stream, state, auth_token));
                }
            }
        }

        tracing::info!("Rune daemon TCP server stopped");
        Ok(())
    }

    #[cfg(windows)]
    async fn run_named_pipe(&self, pipe_name: &str) -> anyhow::Result<()> {
        use tokio::net::windows::named_pipe::ServerOptions;

        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(pipe_name)?;
        tracing::info!(%pipe_name, "Rune daemon IPC server listening on Windows Named Pipe");

        let cancel = self.cancel_token.clone();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = server.connect() => {
                    match res {
                        Ok(()) => {
                            let connected_pipe = server;
                            match ServerOptions::new().reject_remote_clients(true).create(pipe_name) {
                                Ok(next) => {
                                    server = next;
                                }
                                Err(e) => {
                                    tracing::error!(%e, "Failed to create next named pipe instance");
                                    break;
                                }
                            }

                            let state = self.state.clone();
                            let auth_token = self.auth_token.clone();
                            tokio::spawn(process_ipc_stream(connected_pipe, state, auth_token));
                        }
                        Err(e) => {
                            tracing::warn!(%e, "Named pipe connect error, recreating server instance");
                            match ServerOptions::new().reject_remote_clients(true).create(pipe_name) {
                                Ok(next) => {
                                    server = next;
                                }
                                Err(err) => {
                                    tracing::error!(%err, "Failed to recreate named pipe instance");
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        tracing::info!("Rune daemon Named Pipe server stopped");
        Ok(())
    }

    pub fn stop(&self) {
        self.cancel_token.cancel();
    }
}

async fn process_ipc_stream<S>(stream: S, state: Arc<Mutex<DaemonState>>, auth_token: AuthToken)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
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
