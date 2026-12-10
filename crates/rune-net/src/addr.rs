use iroh::{EndpointAddr, PublicKey};
pub use iroh_p2p_core::PeerBook;
use iroh_p2p_core::{EndpointId, Identity};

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
    ticket
        .to_endpoint_addr()
        .map_err(|e| NetError::Other(e.to_string()))
}

pub fn endpoint_addr_to_ticket(
    identity: &Identity,
    addr: &EndpointAddr,
    name: &str,
    cidr: &str,
    net_id: [u8; 16],
    created_at_ms: u64,
) -> Result<NetworkTicket> {
    let relay_url = addr.relay_urls().next().map(|u| u.to_string());
    let direct_addrs = addr.ip_addrs().copied().collect();
    let mut ticket = NetworkTicket::new_unsigned(
        net_id,
        name,
        cidr,
        identity.endpoint_id(),
        relay_url,
        direct_addrs,
        created_at_ms,
    );
    ticket.sign(identity)?;
    Ok(ticket)
}
