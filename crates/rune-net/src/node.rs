use iroh::Endpoint;
use iroh::endpoint::{QuicTransportConfig, presets};
use iroh::protocol::Router;
use iroh_p2p_core::{EndpointId, Identity};
use rune_protocol::{ControlMessage, DatagramPacket, NetworkTicket, RUN_CTRL_ALPN, RUN_VPN_ALPN};
use std::sync::Arc;

use crate::addr::{PeerBook, endpoint_addr_to_ticket};
use crate::control::ControlProtocol;
use crate::error::Result;
use crate::events::{InboundControl, InboundDatagram};
use crate::session::ConnectionManager;
use crate::vpn::VpnProtocol;

pub struct RuneNet {
    identity: Identity,
    endpoint: Endpoint,
    peer_book: PeerBook,
    conn_mgr: ConnectionManager,
    control_proto: ControlProtocol,
    inbound_datagrams: async_channel::Receiver<InboundDatagram>,
    inbound_control: async_channel::Receiver<InboundControl>,
    _router: Arc<Router>,
}

impl RuneNet {
    pub async fn start(identity: Identity) -> Result<Self> {
        let (datagram_tx, datagram_rx) = async_channel::bounded(16384);
        let (control_tx, control_rx) = async_channel::bounded(256);

        // Configure QUIC transport with datagram support (4 MB buffers)
        let transport_config = QuicTransportConfig::builder()
            .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
            .datagram_send_buffer_size(4 * 1024 * 1024)
            .build();

        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(identity.secret().clone())
            .transport_config(transport_config)
            .alpns(vec![RUN_VPN_ALPN.to_vec(), RUN_CTRL_ALPN.to_vec()])
            .bind()
            .await?;

        // Wait briefly for relay discovery without preventing local/offline startup.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), endpoint.online()).await;

        let peer_book = PeerBook::new();
        let conn_mgr = ConnectionManager::new(endpoint.clone(), peer_book.clone(), datagram_tx);
        let control_proto = ControlProtocol::new(control_tx, peer_book.clone());
        let vpn_proto = VpnProtocol::new(conn_mgr.clone());

        let router = Router::builder(endpoint.clone())
            .accept(RUN_VPN_ALPN, vpn_proto)
            .accept(RUN_CTRL_ALPN, control_proto.clone())
            .spawn();

        Ok(Self {
            identity,
            endpoint,
            peer_book,
            conn_mgr,
            control_proto,
            inbound_datagrams: datagram_rx,
            inbound_control: control_rx,
            _router: Arc::new(router),
        })
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.identity.endpoint_id()
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn peer_book(&self) -> &PeerBook {
        &self.peer_book
    }

    pub fn inbound_datagrams(&self) -> &async_channel::Receiver<InboundDatagram> {
        &self.inbound_datagrams
    }

    pub fn inbound_control(&self) -> &async_channel::Receiver<InboundControl> {
        &self.inbound_control
    }

    pub async fn send_datagram(&self, peer: EndpointId, packet: DatagramPacket) -> Result<()> {
        self.conn_mgr.send_datagram(peer, packet).await
    }

    /// Fast non-blocking wire datagram dispatch.
    pub fn send_fast_datagram(&self, peer: EndpointId, bytes: bytes::Bytes) {
        self.conn_mgr.send_fast_datagram(peer, bytes);
    }

    pub async fn send_control_request(
        &self,
        peer: EndpointId,
        request: &ControlMessage,
    ) -> Result<ControlMessage> {
        self.control_proto
            .send_request(&self.endpoint, peer, request)
            .await
    }

    pub fn ticket(&self, name: &str, cidr: &str, net_id: [u8; 16]) -> Result<NetworkTicket> {
        let addr = self.endpoint.addr();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        endpoint_addr_to_ticket(&self.identity, &addr, name, cidr, net_id, now)
    }
}
