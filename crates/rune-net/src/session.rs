use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh_p2p_core::EndpointId;
use parking_lot::{Mutex, RwLock};
use rune_protocol::{DatagramPacket, RUN_VPN_ALPN};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use crate::addr::PeerBook;
use crate::error::{NetError, Result};
use crate::events::InboundDatagram;

#[derive(Clone)]
pub struct ConnectionManager {
    endpoint: iroh::Endpoint,
    peer_book: PeerBook,
    connections: Arc<RwLock<HashMap<EndpointId, Connection>>>,
    pending_connects: Arc<Mutex<HashSet<EndpointId>>>,
    pending_packets: Arc<Mutex<HashMap<EndpointId, VecDeque<Bytes>>>>,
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
            pending_connects: Arc::new(Mutex::new(HashSet::new())),
            pending_packets: Arc::new(Mutex::new(HashMap::new())),
            inbound_tx,
        }
    }

    /// Retrieve active connection for a peer without blocking.
    pub fn get_live_connection(&self, peer: &EndpointId) -> Option<Connection> {
        let guard = self.connections.read();
        if let Some(conn) = guard.get(peer)
            && conn.close_reason().is_none()
        {
            return Some(conn.clone());
        }
        None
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
        self.spawn_datagram_reader(peer, conn.clone());

        // Flush any packets queued while handshake was in progress
        let queued = self.pending_packets.lock().remove(&peer);
        if let Some(queue) = queued {
            for pkt in queue {
                let _ = conn.send_datagram(pkt);
            }
        }
    }

    /// Get existing live connection or connect to the peer.
    pub async fn get_or_connect(&self, peer: EndpointId) -> Result<Connection> {
        if let Some(conn) = self.get_live_connection(&peer) {
            return Ok(conn);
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

        // Flush any packets queued while handshake was in progress
        let queued = self.pending_packets.lock().remove(&peer);
        if let Some(queue) = queued {
            for pkt in queue {
                let _ = conn.send_datagram(pkt);
            }
        }

        Ok(conn)
    }

    /// Send a pre-framed wire datagram without blocking the calling thread.
    /// If connection is established, it is dispatched immediately.
    /// If connection is not yet ready, the datagram is buffered (up to 64 packets)
    /// and a background connection attempt is initiated.
    pub fn send_fast_datagram(&self, peer: EndpointId, bytes: Bytes) {
        // Fast-path: dispatch directly while holding read lock to avoid conn.clone() Arc atomic refcounts
        {
            let guard = self.connections.read();
            if let Some(conn) = guard.get(&peer) {
                if conn.close_reason().is_none() {
                    if let Err(e) = conn.send_datagram(bytes) {
                        tracing::trace!(%peer, %e, "fast send datagram dropped by transport");
                    }
                    return;
                }
            }
        }

        // Buffer packet for delivery once connected
        {
            let mut packets = self.pending_packets.lock();
            let queue = packets.entry(peer).or_default();
            if queue.len() >= 64 {
                queue.pop_front(); // drop oldest packet during handshake
            }
            queue.push_back(bytes);
        }

        // Spawn background connection if not already in flight
        let mut connects = self.pending_connects.lock();
        if connects.insert(peer) {
            let this = self.clone();
            tokio::spawn(async move {
                match this.get_or_connect(peer).await {
                    Ok(conn) => {
                        let queued = this.pending_packets.lock().remove(&peer);
                        if let Some(queue) = queued {
                            for pkt in queue {
                                let _ = conn.send_datagram(pkt);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::debug!(%peer, %e, "background handshake failed");
                        this.pending_packets.lock().remove(&peer);
                    }
                }
                this.pending_connects.lock().remove(&peer);
            });
        }
    }

    /// Send a datagram packet to a peer.
    pub async fn send_datagram(&self, peer: EndpointId, packet: DatagramPacket) -> Result<()> {
        let conn = self.get_or_connect(peer).await?;
        let bytes = packet.encode();
        conn.send_datagram(bytes)
            .map_err(|e| NetError::Datagram(e.to_string()))?;
        Ok(())
    }

    fn spawn_datagram_reader(&self, peer: EndpointId, conn: Connection) {
        let inbound_tx = self.inbound_tx.clone();
        let connections = self.connections.clone();

        tokio::spawn(async move {
            loop {
                match conn.read_datagram().await {
                    Ok(bytes) => match DatagramPacket::decode(bytes) {
                        Ok(packet) => {
                            if inbound_tx
                                .send(InboundDatagram {
                                    sender: peer,
                                    packet,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::trace!(%peer, %e, "dropping invalid datagram frame");
                        }
                    },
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
