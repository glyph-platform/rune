use std::collections::HashMap;
use std::sync::Arc;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;

use rune_crypto::{EndpointId, ReplayFilter};
use rune_net::RuneNet;
use rune_protocol::{
    ControlMessage, JoinRequest, JoinResponse, PeerAnnouncement, PeerInfo, PeerLeave,
};
use tokio_util::sync::CancellationToken;

use crate::ip_pool::IpPool;
use crate::router::CryptokeyRouter;

pub struct HostCoordinator {
    net: Arc<RuneNet>,
    router: CryptokeyRouter,
    ip_pool: Arc<Mutex<IpPool>>,
    active_peers: Arc<RwLock<HashMap<EndpointId, PeerInfo>>>,
    replay_filter: Arc<ReplayFilter>,
    cancel_token: CancellationToken,
}

impl HostCoordinator {
    pub fn new(
        net: Arc<RuneNet>,
        router: CryptokeyRouter,
        ip_pool: IpPool,
    ) -> Self {
        let host_id = net.endpoint_id();
        let host_ip = ip_pool.host_ip();

        // Host routes to its own virtual IP
        router.add_route(host_id, host_ip);

        Self {
            net,
            router,
            ip_pool: Arc::new(Mutex::new(ip_pool)),
            active_peers: Arc::new(RwLock::new(HashMap::new())),
            replay_filter: Arc::new(ReplayFilter::default()),
            cancel_token: CancellationToken::new(),
        }
    }

    pub fn start(&self) {
        let net = self.net.clone();
        let router = self.router.clone();
        let ip_pool = self.ip_pool.clone();
        let active_peers = self.active_peers.clone();
        let replay_filter = self.replay_filter.clone();
        let cancel = self.cancel_token.clone();

        tokio::spawn(async move {
            let ctrl_rx = net.inbound_control().clone();
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    item = ctrl_rx.recv() => {
                        let Ok(inbound) = item else { break };
                        match inbound.message {
                            ControlMessage::JoinRequest(mut req) => {
                                let resp = handle_join(
                                    &mut req,
                                    &net,
                                    &router,
                                    &ip_pool,
                                    &active_peers,
                                    &replay_filter,
                                ).await;
                                let _ = inbound.respond_tx.send(ControlMessage::JoinResponse(resp));
                            }
                            ControlMessage::PeerLeave(leave) => {
                                handle_leave(&leave, &router, &ip_pool, &active_peers);
                            }
                            ControlMessage::RouteSyncRequest { .. } => {
                                let peers: Vec<PeerInfo> = active_peers.read().values().cloned().collect();
                                let _ = inbound.respond_tx.send(ControlMessage::RouteSyncResponse { peers });
                            }
                            ControlMessage::Ping { seq, timestamp_ms } => {
                                let _ = inbound.respond_tx.send(ControlMessage::Pong { seq, timestamp_ms });
                            }
                            _ => {}
                        }
                    }
                }
            }
        });
    }

    pub fn stop(&self) {
        self.cancel_token.cancel();
    }
}

async fn handle_join(
    req: &mut JoinRequest,
    net: &RuneNet,
    router: &CryptokeyRouter,
    ip_pool: &Arc<Mutex<IpPool>>,
    active_peers: &Arc<RwLock<HashMap<EndpointId, PeerInfo>>>,
    replay_filter: &ReplayFilter,
) -> JoinResponse {
    // 1. Verify cryptographic signature
    if let Err(e) = req.verify() {
        return JoinResponse {
            success: false,
            assigned_ip: None,
            subnet_prefix: 24,
            host_endpoint: net.endpoint_id(),
            peers: vec![],
            error_msg: Some(format!("Invalid signature: {e}")),
        };
    }

    // 2. Anti-replay filter
    if let Err(e) = replay_filter.check_and_record(req.timestamp_ms, &req.nonce) {
        return JoinResponse {
            success: false,
            assigned_ip: None,
            subnet_prefix: 24,
            host_endpoint: net.endpoint_id(),
            peers: vec![],
            error_msg: Some(format!("Replay check failed: {e}")),
        };
    }

    // 3. Allocate virtual IP
    let client_id = req.client_endpoint;
    let (assigned_ip, prefix) = {
        let mut pool = ip_pool.lock();
        match pool.allocate(client_id, req.requested_ip) {
            Ok(ip) => (ip, pool.prefix()),
            Err(e) => {
                return JoinResponse {
                    success: false,
                    assigned_ip: None,
                    subnet_prefix: 24,
                    host_endpoint: net.endpoint_id(),
                    peers: vec![],
                    error_msg: Some(format!("IP allocation failed: {e}")),
                };
            }
        }
    };

    // 4. Update Host Cryptokey Router
    router.add_route(client_id, assigned_ip);

    // 5. Update PeerBook with client's direct addresses
    let _ = net.peer_book().update_raw(client_id, None, &req.client_addrs);

    let new_peer_info = PeerInfo {
        endpoint_id: client_id,
        virtual_ip: assigned_ip,
        direct_addrs: req.client_addrs.clone(),
        relay_url: None,
        hostname: req.hostname.clone(),
    };

    // 6. Collect current peers list to return to the new client
    let peers_list: Vec<PeerInfo> = {
        let mut peers = active_peers.write();
        let list = peers.values().cloned().collect();
        peers.insert(client_id, new_peer_info.clone());
        list
    };

    // 7. Broadcast announcement to existing peers
    let existing_peers: Vec<EndpointId> = peers_list.iter().map(|p| p.endpoint_id).collect();
    let net_clone = net.endpoint().clone();
    let peer_book_clone = net.peer_book().clone();

    tokio::spawn(async move {
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let announcement = ControlMessage::PeerAnnouncement(PeerAnnouncement::new_unsigned(
            new_peer_info,
            now,
            nonce,
        ));

        for peer in existing_peers {
            if let Ok(_addr) = peer_book_clone.get_or_create(peer) {
                let _ = rune_net::control::ControlProtocol::new(
                    async_channel::unbounded().0,
                    peer_book_clone.clone(),
                )
                .send_request(&net_clone, peer, &announcement)
                .await;
            }
        }
    });

    JoinResponse {
        success: true,
        assigned_ip: Some(assigned_ip),
        subnet_prefix: prefix,
        host_endpoint: net.endpoint_id(),
        peers: peers_list,
        error_msg: None,
    }
}

fn handle_leave(
    leave: &PeerLeave,
    router: &CryptokeyRouter,
    ip_pool: &Arc<Mutex<IpPool>>,
    active_peers: &Arc<RwLock<HashMap<EndpointId, PeerInfo>>>,
) {
    if leave.verify().is_ok() {
        let peer_id = leave.endpoint_id;
        router.remove_peer(peer_id);
        ip_pool.lock().release(peer_id);
        active_peers.write().remove(&peer_id);
    }
}
