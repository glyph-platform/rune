use iroh::{EndpointAddr, PublicKey, RelayUrl};
pub use iroh_p2p_core::PeerBook;
use iroh_p2p_core::{EndpointId, Identity};
use std::net::SocketAddr;

use crate::error::{NetError, Result};
use rune_protocol::NetworkTicket;

pub fn to_iroh_pubkey(id: EndpointId) -> Result<PublicKey> {
    id.to_iroh_pubkey()
        .map_err(|e| NetError::Other(e.to_string()))
}

pub fn from_iroh_pubkey(pk: PublicKey) -> EndpointId {
    EndpointId::from(pk)
}

pub fn ticket_to_endpoint_addr(ticket: &NetworkTicket) -> Result<EndpointAddr> {
    let pubkey = to_iroh_pubkey(ticket.host_endpoint)?;
    let mut addr = EndpointAddr::new(pubkey);

    if let Some(url_str) = &ticket.relay_url {
        let trimmed = url_str.trim();
        if !trimmed.is_empty()
            && let Ok(relay) = trimmed.parse::<RelayUrl>()
        {
            addr = addr.with_relay_url(relay);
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
