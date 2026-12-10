use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::str::FromStr;

use crate::constants::TICKET_PREFIX;
use crate::error::{ProtocolError, Result};
pub use iroh_p2p_core::SignedTicket;
use iroh_p2p_core::{EndpointId, Identity};

pub const TICKET_SIGN_DOMAIN: &[u8] = iroh_p2p_core::TICKET_SIGN_DOMAIN;

/// Mesh network payload carried inside a cryptographically signed P2P ticket.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NetworkPayload {
    pub network_id: [u8; 16],
    pub network_name: String,
    pub network_cidr: String,
}

/// A self-contained ticket allowing nodes to discover and join a Rune mesh network,
/// backed by `iroh-p2p-core::SignedTicket`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NetworkTicket(pub SignedTicket<NetworkPayload>);

impl Deref for NetworkTicket {
    type Target = SignedTicket<NetworkPayload>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for NetworkTicket {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl NetworkTicket {
    pub fn new_unsigned(
        network_id: [u8; 16],
        network_name: impl Into<String>,
        network_cidr: impl Into<String>,
        host_endpoint: EndpointId,
        relay_url: Option<String>,
        direct_addrs: Vec<SocketAddr>,
        created_at_ms: u64,
    ) -> Self {
        Self(SignedTicket::new_unsigned_scoped(
            host_endpoint,
            relay_url,
            direct_addrs,
            created_at_ms,
            TICKET_PREFIX,
            NetworkPayload {
                network_id,
                network_name: network_name.into(),
                network_cidr: network_cidr.into(),
            },
        ))
    }

    pub fn host_endpoint(&self) -> EndpointId {
        self.0.endpoint_id
    }

    pub fn network_id(&self) -> [u8; 16] {
        self.0.payload.network_id
    }

    pub fn network_name(&self) -> &str {
        &self.0.payload.network_name
    }

    pub fn network_cidr(&self) -> &str {
        &self.0.payload.network_cidr
    }

    fn verify_scope(&self) -> Result<()> {
        if self.0.app_scope.as_deref() != Some(TICKET_PREFIX) {
            return Err(ProtocolError::TicketFormat(format!(
                "ticket is not scoped to '{TICKET_PREFIX}'"
            )));
        }
        Ok(())
    }

    /// Canonical bytes that are signed by the host Identity.
    pub fn sign_bytes(&self) -> Result<Vec<u8>> {
        self.verify_scope()?;
        self.0.sign_bytes().map_err(ProtocolError::Crypto)
    }

    /// Sign this ticket using the host's Identity.
    pub fn sign(&mut self, identity: &Identity) -> Result<()> {
        self.verify_scope()?;
        self.0.sign(identity).map_err(ProtocolError::Crypto)
    }

    /// Verify ticket signature against host_endpoint.
    pub fn verify(&self) -> Result<()> {
        self.verify_scope()?;
        self.0.verify().map_err(ProtocolError::Crypto)
    }

    /// Encode to `rune-net:v1:...` Base32 string.
    pub fn encode_string(&self) -> Result<String> {
        self.verify_scope()?;
        self.0
            .encode_base32(TICKET_PREFIX)
            .map_err(|e| ProtocolError::TicketFormat(e.to_string()))
    }

    /// Decode from Base32 string.
    pub fn decode_string(s: &str) -> Result<Self> {
        let ticket = SignedTicket::decode_base32(s, TICKET_PREFIX)
            .map_err(|e| ProtocolError::TicketFormat(e.to_string()))?;
        let ticket = Self(ticket);
        ticket.verify_scope()?;
        Ok(ticket)
    }
}

impl From<SignedTicket<NetworkPayload>> for NetworkTicket {
    fn from(inner: SignedTicket<NetworkPayload>) -> Self {
        Self(inner)
    }
}

impl From<NetworkTicket> for SignedTicket<NetworkPayload> {
    fn from(ticket: NetworkTicket) -> Self {
        ticket.0
    }
}

impl fmt::Display for NetworkTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.encode_string() {
            Ok(s) => f.write_str(&s),
            Err(_) => f.write_str("<invalid-ticket>"),
        }
    }
}

impl FromStr for NetworkTicket {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self> {
        Self::decode_string(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ticket_sign_verify_and_string_roundtrip() {
        let id = Identity::generate();
        let mut ticket = NetworkTicket::new_unsigned(
            [7u8; 16],
            "Rune Mesh Alpha",
            "10.0.0.0/24",
            id.endpoint_id(),
            Some("https://relay.n0.iroh.computer".into()),
            vec!["127.0.0.1:8080".parse().unwrap()],
            1700000000000,
        );
        ticket.sign(&id).unwrap();
        assert!(ticket.verify().is_ok());

        let encoded = ticket.encode_string().unwrap();
        assert!(encoded.starts_with(TICKET_PREFIX));

        let decoded = NetworkTicket::decode_string(&encoded).unwrap();
        assert_eq!(ticket, decoded);
    }

    #[test]
    fn test_unscoped_cross_application_ticket_rejected() {
        let id = Identity::generate();
        let payload = NetworkPayload {
            network_id: [7u8; 16],
            network_name: "Foreign Mesh".into(),
            network_cidr: "10.0.0.0/24".into(),
        };
        let mut foreign =
            SignedTicket::new_unsigned(id.endpoint_id(), None, vec![], 1700000000000, payload);
        foreign.sign(&id).unwrap();

        let encoded = foreign.encode_base32("foreign-net:v1:").unwrap();
        let forged = encoded.replace("foreign-net:v1:", TICKET_PREFIX);
        let wrapped = NetworkTicket::from(foreign);

        assert!(matches!(
            wrapped.verify(),
            Err(ProtocolError::TicketFormat(message)) if message.contains("scope")
        ));
        assert!(matches!(
            NetworkTicket::decode_string(&forged),
            Err(ProtocolError::TicketFormat(message)) if message.contains("scope")
        ));
    }

    #[test]
    fn test_tampered_ticket_fails_verification() {
        let id = Identity::generate();
        let mut ticket = NetworkTicket::new_unsigned(
            [7u8; 16],
            "Rune Mesh Alpha",
            "10.0.0.0/24",
            id.endpoint_id(),
            None,
            vec![],
            1700000000000,
        );
        ticket.sign(&id).unwrap();

        let mut tampered = ticket.clone();
        tampered.payload.network_name = "Evil Modified Mesh".to_string();
        assert!(tampered.verify().is_err());
    }
}
