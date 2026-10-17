use std::collections::HashMap;
use std::sync::Arc;
use iroh::endpoint::Connection;
use parking_lot::RwLock;
use rune_crypto::EndpointId;
use rune_protocol::{DatagramPacket, RUN_VPN_ALPN};

use crate::addr::PeerBook;
use crate::error::{NetError, Result};
use crate::events::InboundDatagram;

#[derive(Clone)]
pub struct ConnectionManager {
    endpoint: iroh::Endpoint,
    peer_book: PeerBook,
    connections: Arc<RwLock<HashMap<EndpointId, Connection>>>,
    inbound_tx: async_channel::Sender<InboundDatagram>,
}

impl std::fmt::Debug for ConnectionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionManager")
            .field("connections", &self.connections.read().len())
            .finish()
    }
}

impl ConnectionManager {
    pub fn new(
        endpoint: iroh::Endpoint,
        peer_book: PeerBook,
        inbound_tx: async_channel::Sender<InboundDatagram>,
    ) -> Self {
        Self {
            endpoint,
            peer_book,
            connections: Arc::new(RwLock::new(HashMap::new())),
            inbound_tx,
        }
    }

    /// Register an incoming connection from a peer on RUN_VPN_ALPN.
    pub fn register_connection(&self, peer: EndpointId, conn: Connection) {
        // Update peer addresses
        for path in conn.paths().iter() {
            match path.remote_addr() {
                iroh::TransportAddr::Ip(ip) => self.peer_book.add_ip(peer, *ip),
                iroh::TransportAddr::Relay(relay) => self.peer_book.add_relay(peer, relay.clone()),
                _ => {}
            }
        }

        self.connections.write().insert(peer, conn.clone());
        self.spawn_datagram_reader(peer, conn);
    }

    /// Get existing live connection or connect to the peer.
    pub async fn get_or_connect(&self, peer: EndpointId) -> Result<Connection> {
        if let Some(conn) = self.connections.read().get(&peer).cloned() {
            if conn.close_reason().is_none() {
                return Ok(conn);
            }
        }

        let addr = self.peer_book.get_or_create(peer)?;
        tracing::debug!(%peer, "connecting to peer for VPN datagrams");
        let conn = self
            .endpoint
            .connect(addr, RUN_VPN_ALPN)
            .await
            .map_err(|e| NetError::Connect(e.to_string()))?;

        for path in conn.paths().iter() {
            match path.remote_addr() {
                iroh::TransportAddr::Ip(ip) => self.peer_book.add_ip(peer, *ip),
                iroh::TransportAddr::Relay(relay) => self.peer_book.add_relay(peer, relay.clone()),
                _ => {}
            }
        }

        self.connections.write().insert(peer, conn.clone());
        self.spawn_datagram_reader(peer, conn.clone());
        Ok(conn)
    }

    /// Send a datagram packet to a peer.
    pub async fn send_datagram(&self, peer: EndpointId, packet: DatagramPacket) -> Result<()> {
        let conn = self.get_or_connect(peer).await?;
        let bytes = packet.encode();
        conn.send_datagram(bytes).map_err(|e| NetError::Datagram(e.to_string()))?;
        Ok(())
    }

    fn spawn_datagram_reader(&self, peer: EndpointId, conn: Connection) {
        let inbound_tx = self.inbound_tx.clone();
        let connections = self.connections.clone();

        tokio::spawn(async move {
            loop {
                match conn.read_datagram().await {
                    Ok(bytes) => {
                        match DatagramPacket::decode(bytes) {
                            Ok(packet) => {
                                if inbound_tx.send(InboundDatagram { sender: peer, packet }).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                tracing::trace!(%peer, %e, "dropping invalid datagram frame");
                            }
                        }
                    }
                    Err(e) => {
                        tracing::debug!(%peer, %e, "datagram reader loop closed");
                        connections.write().remove(&peer);
                        break;
                    }
                }
            }
        });
    }
}
