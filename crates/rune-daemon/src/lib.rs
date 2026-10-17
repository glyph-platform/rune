pub mod auth;
pub mod client;
pub mod ipc;
pub mod server;
pub mod state;

pub use auth::AuthToken;
pub use client::DaemonClient;
pub use ipc::{
    DEFAULT_DAEMON_ADDR, DEFAULT_DAEMON_PORT, DEFAULT_IPC_TARGET, DEFAULT_PIPE_NAME, DaemonRequest,
    DaemonResponse, IpcRequest, PeerStatus, is_named_pipe,
};
pub use server::DaemonServer;
pub use state::DaemonState;

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_p2p_core::Identity;

    #[tokio::test]
    async fn test_daemon_ipc_roundtrip() {
        let test_port = 48199;
        let test_addr = format!("127.0.0.1:{}", test_port);

        let id = Identity::generate();
        let token = AuthToken::generate();
        let state = DaemonState::new(id);
        let server = DaemonServer::new(state, token.clone());

        tokio::spawn({
            let addr = test_addr.clone();
            async move {
                let _ = server.run(Some(&addr)).await;
            }
        });

        // Give server a moment to bind
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = DaemonClient::new(&test_addr, token);
        assert!(client.is_running().await);

        // Check status (initially idle)
        let resp = client.send_request(&DaemonRequest::Status).await.unwrap();
        match resp {
            DaemonResponse::StatusResult { running, role, .. } => {
                assert!(!running);
                assert_eq!(role, "idle");
            }
            other => panic!("expected StatusResult, got {:?}", other),
        }

        // Init network (using mock TUN)
        let init_resp = client
            .send_request(&DaemonRequest::InitNetwork {
                name: "Test-Mesh".into(),
                cidr: "10.0.0.0/24".into(),
                use_mock_tun: true,
            })
            .await
            .unwrap();

        let ticket_str = match init_resp {
            DaemonResponse::InitResult {
                ticket,
                host_ip,
                cidr,
            } => {
                assert_eq!(host_ip, "10.0.0.1");
                assert_eq!(cidr, "10.0.0.0/24");
                ticket
            }
            other => panic!("expected InitResult, got {:?}", other),
        };

        assert!(ticket_str.starts_with("rune-net:v1:"));

        // Status should now be running as host
        let status_resp = client.send_request(&DaemonRequest::Status).await.unwrap();
        match status_resp {
            DaemonResponse::StatusResult {
                running,
                role,
                virtual_ip,
                ..
            } => {
                assert!(running);
                assert_eq!(role, "host");
                assert_eq!(virtual_ip, Some("10.0.0.1".into()));
            }
            other => panic!("expected StatusResult, got {:?}", other),
        }

        // Teardown
        let down_resp = client.send_request(&DaemonRequest::Down).await.unwrap();
        match down_resp {
            DaemonResponse::DownResult { success } => assert!(success),
            other => panic!("expected DownResult, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_daemon_ipc_unauthorized() {
        let test_port = 48198;
        let test_addr = format!("127.0.0.1:{}", test_port);

        let id = Identity::generate();
        let valid_token = AuthToken::generate();
        let state = DaemonState::new(id);
        let server = DaemonServer::new(state, valid_token);

        tokio::spawn({
            let addr = test_addr.clone();
            async move {
                let _ = server.run(Some(&addr)).await;
            }
        });

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let wrong_client = DaemonClient::new(&test_addr, AuthToken::new("wrong-auth-token-12345"));
        let resp = wrong_client
            .send_request(&DaemonRequest::Status)
            .await
            .unwrap();

        match resp {
            DaemonResponse::Unauthorized { message } => {
                assert!(message.contains("invalid or missing auth token"));
            }
            other => panic!("expected Unauthorized response, got {:?}", other),
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn test_daemon_windows_named_pipe_roundtrip() {
        let pipe_name = format!(r"\\.\pipe\rune-test-{}", rand::random::<u64>());

        let id = Identity::generate();
        let token = AuthToken::generate();
        let state = DaemonState::new(id);
        let server = DaemonServer::new(state, token.clone());

        tokio::spawn({
            let pipe = pipe_name.clone();
            async move {
                let _ = server.run(Some(&pipe)).await;
            }
        });

        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        let client = DaemonClient::new(&pipe_name, token);
        assert!(client.is_running().await);

        let resp = client.send_request(&DaemonRequest::Status).await.unwrap();
        match resp {
            DaemonResponse::StatusResult { running, role, .. } => {
                assert!(!running);
                assert_eq!(role, "idle");
            }
            other => panic!("expected StatusResult, got {:?}", other),
        }
    }
}
