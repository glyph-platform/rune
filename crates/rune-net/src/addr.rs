use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use iroh::{EndpointAddr, PublicKey, RelayUrl};
use parking_lot::RwLock;

use rune_crypto::{EndpointId, Identity};
use rune_protocol::NetworkTicket;
use crate::error::{NetError, Result};

pub fn to_iroh_pubkey(id: EndpointId) -> Result<PublicKey> {
    PublicKey::from_bytes(id.as_bytes()).map_err(|_| NetError::Other("invalid endpoint id".into()))
}

pub fn from_iroh_pubkey(pk: PublicKey) -> EndpointId {
    EndpointId(*pk.as_bytes())
}

pub fn ticket_to_endpoint_addr(ticket: &NetworkTicket) -> Result<EndpointAddr> {
    let pubkey = to_iroh_pubkey(ticket.host_endpoint)?;
    let mut addr = EndpointAddr::new(pubkey);

    if let Some(url_str) = &ticket.relay_url {
        let trimmed = url_str.trim();
        if !trimmed.is_empty() {
            if let Ok(relay) = trimmed.parse::<RelayUrl>() {
                addr = addr.with_relay_url(relay);
            }
        }
    }

    for sock in &ticket.direct_addrs {
        addr = addr.with_ip_addr(*sock);
    }

    Ok(addr)
}

pub fn endpoint_addr_to_ticket(
    identity: &Identity,
    addr: &EndpointAddr,
    name: &str,
    cidr: &str,
    net_id: [u8; 16],
    created_at_ms: u64,
) -> NetworkTicket {
    let relay_url = addr.relay_urls().next().map(|u| u.to_string());
    let direct_addrs: Vec<SocketAddr> = addr.ip_addrs().copied().collect();

    let mut ticket = NetworkTicket::new_unsigned(
        net_id,
        name,
        cidr,
        identity.endpoint_id(),
        relay_url,
        direct_addrs,
        created_at_ms,
    );
    ticket.sign(identity);
    ticket
}

#[derive(Clone, Default, Debug)]
pub struct PeerBook {
    addrs: Arc<RwLock<HashMap<EndpointId, EndpointAddr>>>,
}

impl PeerBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&self, addr: EndpointAddr) {
        let peer = from_iroh_pubkey(addr.id);
        let mut map = self.addrs.write();
        let entry = map.entry(peer).or_insert_with(|| EndpointAddr::new(addr.id));
        for ip in addr.ip_addrs() {
            *entry = entry.clone().with_ip_addr(*ip);
        }
        for relay in addr.relay_urls() {
            *entry = entry.clone().with_relay_url(relay.clone());
        }
    }

    pub fn update_raw(
        &self,
        peer: EndpointId,
        relay_url: Option<&str>,
        direct_addrs: &[SocketAddr],
    ) -> Result<()> {
        let pubkey = to_iroh_pubkey(peer)?;
        let mut addr = EndpointAddr::new(pubkey);

        if let Some(url) = relay_url {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                if let Ok(relay) = trimmed.parse::<RelayUrl>() {
                    addr = addr.with_relay_url(relay);
                }
            }
        }

        for &sock in direct_addrs {
            addr = addr.with_ip_addr(sock);
        }

        self.update(addr);
        Ok(())
    }

    pub fn add_ip(&self, peer: EndpointId, ip: SocketAddr) {
        if let Ok(pubkey) = to_iroh_pubkey(peer) {
            let mut map = self.addrs.write();
            let entry = map.entry(peer).or_insert_with(|| EndpointAddr::new(pubkey));
            *entry = entry.clone().with_ip_addr(ip);
        }
    }

    pub fn add_relay(&self, peer: EndpointId, relay: RelayUrl) {
        if let Ok(pubkey) = to_iroh_pubkey(peer) {
            let mut map = self.addrs.write();
            let entry = map.entry(peer).or_insert_with(|| EndpointAddr::new(pubkey));
            *entry = entry.clone().with_relay_url(relay);
        }
    }

    pub fn get(&self, peer: EndpointId) -> Option<EndpointAddr> {
        self.addrs.read().get(&peer).cloned()
    }

    pub fn get_or_create(&self, peer: EndpointId) -> Result<EndpointAddr> {
        if let Some(addr) = self.get(peer) {
            Ok(addr)
        } else {
            Ok(EndpointAddr::new(to_iroh_pubkey(peer)?))
        }
    }
}
