use rand::RngCore;
use std::net::Ipv4Addr;
use std::sync::Arc;

use iroh_p2p_core::Identity;
use rune_core::{CryptokeyRouter, HostCoordinator, IpPool, PacketForwarder, PeerNode};
use rune_net::RuneNet;
use rune_protocol::NetworkTicket;
use rune_tun::{TunConfig, TunDevice, create_mock_tun, create_tun};

use crate::ipc::{DaemonResponse, PeerStatus};

enum ActiveSession {
    Host {
        _coordinator: HostCoordinator,
        forwarder: PacketForwarder,
        _net: Arc<RuneNet>,
        _ticket: NetworkTicket,
        name: String,
        _cidr: String,
        virtual_ip: Ipv4Addr,
        router: CryptokeyRouter,
    },
    Peer {
        _peer_node: PeerNode,
        forwarder: PacketForwarder,
        _net: Arc<RuneNet>,
        assigned_ip: Ipv4Addr,
        ticket: NetworkTicket,
        router: CryptokeyRouter,
    },
}

pub struct DaemonState {
    identity: Identity,
    session: Option<ActiveSession>,
}

impl DaemonState {
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            session: None,
        }
    }

    pub fn endpoint_id(&self) -> String {
        self.identity.endpoint_id().to_hex()
    }

    pub async fn init_network(
        &mut self,
        name: String,
        cidr: String,
        use_mock_tun: bool,
    ) -> Result<DaemonResponse, String> {
        self.teardown();

        let net = Arc::new(
            RuneNet::start(self.identity.clone())
                .await
                .map_err(|e| format!("Network start error: {e}"))?,
        );
        let router = CryptokeyRouter::new();

        let pool = IpPool::new(&cidr, self.identity.endpoint_id(), None)
            .map_err(|e| format!("IP pool error: {e}"))?;
        let host_ip = pool.host_ip();
        let prefix = pool.prefix();

        let tun: Arc<dyn TunDevice> = if use_mock_tun {
            let (mock, _peer) = create_mock_tun(TunConfig {
                name: "rune0".into(),
                address: host_ip,
                prefix,
                mtu: 1360,
            });
            Arc::new(mock)
        } else {
            match create_tun(TunConfig {
                name: "rune0".into(),
                address: host_ip,
                prefix,
                mtu: 1360,
            }) {
                Ok(dev) => Arc::from(dev),
                Err(e) => {
                    return Err(format!(
                        "Could not create OS TUN adapter (run as Admin, or use --mock for user-space simulation): {e}"
                    ));
                }
            }
        };

        let coord = HostCoordinator::new(net.clone(), router.clone(), pool);
        coord.start();

        let forwarder = PacketForwarder::spawn(tun, net.clone(), router.clone());

        let mut net_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut net_id);
        let ticket = net
            .ticket(&name, &cidr, net_id)
            .map_err(|e| format!("Ticket error: {e}"))?;
        let ticket_str = ticket
            .encode_string()
            .map_err(|e| format!("Ticket encoding error: {e}"))?;

        self.session = Some(ActiveSession::Host {
            _coordinator: coord,
            forwarder,
            _net: net,
            _ticket: ticket,
            name,
            _cidr: cidr.clone(),
            virtual_ip: host_ip,
            router,
        });

        Ok(DaemonResponse::InitResult {
            ticket: ticket_str,
            host_ip: host_ip.to_string(),
            cidr,
        })
    }

    pub async fn join_network(
        &mut self,
        ticket_str: String,
        hostname: String,
        use_mock_tun: bool,
    ) -> Result<DaemonResponse, String> {
        self.teardown();

        let ticket = NetworkTicket::decode_string(&ticket_str)
            .map_err(|e| format!("Invalid ticket string: {e}"))?;

        let net = Arc::new(
            RuneNet::start(self.identity.clone())
                .await
                .map_err(|e| format!("Network start error: {e}"))?,
        );
        let router = CryptokeyRouter::new();

        let peer_node = PeerNode::join(
            &self.identity,
            net.clone(),
            router.clone(),
            ticket.clone(),
            hostname,
        )
        .await
        .map_err(|e| format!("Failed to join mesh network: {e}"))?;

        let assigned_ip = peer_node.assigned_ip();
        let prefix = peer_node.subnet_prefix();

        let tun: Arc<dyn TunDevice> = if use_mock_tun {
            let (mock, _peer) = create_mock_tun(TunConfig {
                name: "rune0".into(),
                address: assigned_ip,
                prefix,
                mtu: 1360,
            });
            Arc::new(mock)
        } else {
            match create_tun(TunConfig {
                name: "rune0".into(),
                address: assigned_ip,
                prefix,
                mtu: 1360,
            }) {
                Ok(dev) => Arc::from(dev),
                Err(e) => {
                    return Err(format!(
                        "Could not create OS TUN adapter (run as Admin, or use --mock for user-space simulation): {e}"
                    ));
                }
            }
        };

        let forwarder = PacketForwarder::spawn(tun, net.clone(), router.clone());

        let host_endpoint = ticket.host_endpoint().to_hex();
        self.session = Some(ActiveSession::Peer {
            _peer_node: peer_node,
            forwarder,
            _net: net,
            assigned_ip,
            ticket,
            router,
        });

        Ok(DaemonResponse::JoinResult {
            assigned_ip: assigned_ip.to_string(),
            subnet_prefix: prefix,
            host_endpoint,
        })
    }

    pub fn status(&self) -> DaemonResponse {
        match &self.session {
            Some(ActiveSession::Host {
                name,
                virtual_ip,
                router,
                ..
            }) => {
                let peers_count = router.list_routes().len().saturating_sub(1);
                DaemonResponse::StatusResult {
                    running: true,
                    role: "host".into(),
                    virtual_ip: Some(virtual_ip.to_string()),
                    network_name: Some(name.clone()),
                    endpoint_id: self.endpoint_id(),
                    peers_count,
                }
            }
            Some(ActiveSession::Peer {
                assigned_ip,
                ticket,
                router,
                ..
            }) => {
                let peers_count = router.list_routes().len();
                DaemonResponse::StatusResult {
                    running: true,
                    role: "peer".into(),
                    virtual_ip: Some(assigned_ip.to_string()),
                    network_name: Some(ticket.network_name().to_string()),
                    endpoint_id: self.endpoint_id(),
                    peers_count,
                }
            }
            None => DaemonResponse::StatusResult {
                running: false,
                role: "idle".into(),
                virtual_ip: None,
                network_name: None,
                endpoint_id: self.endpoint_id(),
                peers_count: 0,
            },
        }
    }

    pub fn peers(&self) -> DaemonResponse {
        match &self.session {
            Some(ActiveSession::Host { router, _net, .. })
            | Some(ActiveSession::Peer { router, _net, .. }) => {
                let routes = router.list_routes();
                let mut peer_statuses = Vec::new();
                for (ip, ep_id) in routes {
                    if ep_id == self.identity.endpoint_id() {
                        continue;
                    }
                    let direct_addrs = _net
                        .peer_book()
                        .get(ep_id)
                        .map(|a| a.ip_addrs().copied().collect())
                        .unwrap_or_default();

                    peer_statuses.push(PeerStatus {
                        endpoint_id: ep_id.to_hex(),
                        virtual_ip: ip.to_string(),
                        direct_addrs,
                        hostname: "peer".into(),
                    });
                }
                DaemonResponse::PeersResult {
                    peers: peer_statuses,
                }
            }
            None => DaemonResponse::PeersResult { peers: vec![] },
        }
    }

    pub fn teardown(&mut self) -> DaemonResponse {
        if let Some(session) = self.session.take() {
            match session {
                ActiveSession::Host {
                    _coordinator,
                    forwarder,
                    ..
                } => {
                    _coordinator.stop();
                    forwarder.stop();
                }
                ActiveSession::Peer {
                    _peer_node,
                    forwarder,
                    ..
                } => {
                    _peer_node.stop();
                    forwarder.stop();
                }
            }
            DaemonResponse::DownResult { success: true }
        } else {
            DaemonResponse::DownResult { success: false }
        }
    }
}
