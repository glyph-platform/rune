use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;

use iroh_p2p_core::EndpointId;

/// WireGuard-style Cryptokey Routing table.
/// Binds virtual IP addresses to Ed25519 cryptographic EndpointIds.
#[derive(Clone, Default, Debug)]
pub struct CryptokeyRouter {
    inner: Arc<RwLock<RouterInner>>,
}

#[derive(Default, Debug)]
struct RouterInner {
    ip_to_peer: HashMap<Ipv4Addr, EndpointId>,
    peer_to_ips: HashMap<EndpointId, HashSet<Ipv4Addr>>,
}

impl CryptokeyRouter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an allowed IP for a peer.
    pub fn add_route(&self, peer: EndpointId, ip: Ipv4Addr) {
        let mut inner = self.inner.write();
        // If IP was previously assigned to another peer, clean it up
        if let Some(old_peer) = inner.ip_to_peer.insert(ip, peer)
            && old_peer != peer
            && let Some(ips) = inner.peer_to_ips.get_mut(&old_peer)
        {
            ips.remove(&ip);
        }
        inner.peer_to_ips.entry(peer).or_default().insert(ip);
    }

    /// Remove all routes for a peer.
    pub fn remove_peer(&self, peer: EndpointId) {
        let mut inner = self.inner.write();
        if let Some(ips) = inner.peer_to_ips.remove(&peer) {
            for ip in ips {
                inner.ip_to_peer.remove(&ip);
            }
        }
    }

    /// Remove a specific IP route.
    pub fn remove_route(&self, ip: Ipv4Addr) {
        let mut inner = self.inner.write();
        if let Some(peer) = inner.ip_to_peer.remove(&ip)
            && let Some(ips) = inner.peer_to_ips.get_mut(&peer)
        {
            ips.remove(&ip);
        }
    }

    /// Lookup destination peer for an outgoing IP packet.
    pub fn lookup(&self, dst_ip: Ipv4Addr) -> Option<EndpointId> {
        self.inner.read().ip_to_peer.get(&dst_ip).copied()
    }

    /// Ingress Filtering / Anti-Spoofing check.
    /// Returns true only if the sender EndpointId is cryptographically authorized to send from `src_ip`.
    pub fn verify_ingress(&self, sender: EndpointId, src_ip: Ipv4Addr) -> bool {
        let inner = self.inner.read();
        match inner.ip_to_peer.get(&src_ip) {
            Some(&authorized_peer) => authorized_peer == sender,
            None => false,
        }
    }

    /// Get all configured routes.
    pub fn list_routes(&self) -> Vec<(Ipv4Addr, EndpointId)> {
        let inner = self.inner.read();
        inner
            .ip_to_peer
            .iter()
            .map(|(&ip, &peer)| (ip, peer))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cryptokey_routing_and_anti_spoofing() {
        let router = CryptokeyRouter::new();
        let peer_b = EndpointId([2u8; 32]);
        let peer_c = EndpointId([3u8; 32]);

        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let ip_c = Ipv4Addr::new(10, 0, 0, 3);

        router.add_route(peer_b, ip_b);
        router.add_route(peer_c, ip_c);

        // Egress lookup
        assert_eq!(router.lookup(ip_b), Some(peer_b));
        assert_eq!(router.lookup(ip_c), Some(peer_c));
        assert_eq!(router.lookup(Ipv4Addr::new(10, 0, 0, 99)), None);

        // Ingress anti-spoofing verification
        // Legitimate packets pass
        assert!(router.verify_ingress(peer_b, ip_b));
        assert!(router.verify_ingress(peer_c, ip_c));

        // Spoofed packet (peer C sends with src ip of peer B) MUST be rejected!
        assert!(!router.verify_ingress(peer_c, ip_b));
        // Spoofed packet (peer B sends with host ip 10.0.0.1) MUST be rejected!
        assert!(!router.verify_ingress(peer_b, Ipv4Addr::new(10, 0, 0, 1)));
    }
}
