use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use crate::constants::TICKET_PREFIX;
use crate::error::{ProtocolError, Result};
use iroh_p2p_core::{EndpointId, Identity, WireSignature, verify};

pub const TICKET_SIGN_DOMAIN: &[u8] = b"rune-ticket-v1";

/// A self-contained ticket allowing nodes to discover and join a Rune mesh network.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NetworkTicket {
    pub network_id: [u8; 16],
    pub network_name: String,
    pub network_cidr: String,
    pub host_endpoint: EndpointId,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<SocketAddr>,
    pub created_at_ms: u64,
    pub signature: WireSignature,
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
        Self {
            network_id,
            network_name: network_name.into(),
            network_cidr: network_cidr.into(),
            host_endpoint,
            relay_url,
            direct_addrs,
            created_at_ms,
            signature: WireSignature::default(),
        }
    }

    /// Canonical bytes that are signed by the host Identity.
    pub fn sign_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct TicketSignPayload<'a> {
            domain: &'static [u8],
            network_id: &'a [u8; 16],
            network_name: &'a str,
            network_cidr: &'a str,
            host_endpoint: &'a EndpointId,
            relay_url: &'a Option<String>,
            direct_addrs: &'a [SocketAddr],
            created_at_ms: u64,
        }

        let payload = TicketSignPayload {
            domain: TICKET_SIGN_DOMAIN,
            network_id: &self.network_id,
            network_name: &self.network_name,
            network_cidr: &self.network_cidr,
            host_endpoint: &self.host_endpoint,
            relay_url: &self.relay_url,
            direct_addrs: &self.direct_addrs,
            created_at_ms: self.created_at_ms,
        };

        bincode::serialize(&payload).unwrap_or_default()
    }

    /// Sign this ticket using the host's Identity.
    pub fn sign(&mut self, identity: &Identity) {
        let bytes = self.sign_bytes();
        self.signature = WireSignature(identity.sign(&bytes));
    }

    /// Verify ticket signature against host_endpoint.
    pub fn verify(&self) -> Result<()> {
        let bytes = self.sign_bytes();
        verify(&self.host_endpoint, &bytes, self.signature.as_bytes())?;
        Ok(())
    }

    /// Encode to `rune-net:v1:...` Base32 string.
    pub fn encode_string(&self) -> Result<String> {
        let binary = bincode::serialize(self)?;
        let mut encoded = BASE32_NOPAD.encode(&binary);
        encoded.make_ascii_lowercase();
        Ok(format!("{TICKET_PREFIX}{encoded}"))
    }

    /// Decode from Base32 string.
    pub fn decode_string(s: &str) -> Result<Self> {
        let s = s.trim();
        let rest = s.strip_prefix(TICKET_PREFIX).unwrap_or(s);
        let binary = BASE32_NOPAD
            .decode(rest.to_ascii_uppercase().as_bytes())
            .map_err(|e| ProtocolError::TicketFormat(e.to_string()))?;
        let ticket: Self = bincode::deserialize(&binary)?;
        ticket.verify()?;
        Ok(ticket)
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
        ticket.sign(&id);
        assert!(ticket.verify().is_ok());

        let encoded = ticket.encode_string().unwrap();
        assert!(encoded.starts_with(TICKET_PREFIX));

        let decoded = NetworkTicket::decode_string(&encoded).unwrap();
        assert_eq!(ticket, decoded);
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
        ticket.sign(&id);

        let mut tampered = ticket.clone();
        tampered.network_name = "Evil Modified Mesh".to_string();
        assert!(tampered.verify().is_err());
    }
}
