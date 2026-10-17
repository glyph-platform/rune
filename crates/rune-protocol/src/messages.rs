use std::net::{Ipv4Addr, SocketAddr};
use serde::{Deserialize, Serialize};

use rune_crypto::{EndpointId, Identity, WireSignature, verify};
use crate::error::Result;

pub const MSG_SIGN_DOMAIN: &[u8] = b"rune-ctrl-v1";

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    pub endpoint_id: EndpointId,
    pub virtual_ip: Ipv4Addr,
    pub direct_addrs: Vec<SocketAddr>,
    pub relay_url: Option<String>,
    pub hostname: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ControlMessage {
    JoinRequest(JoinRequest),
    JoinResponse(JoinResponse),
    PeerAnnouncement(PeerAnnouncement),
    PeerLeave(PeerLeave),
    RouteSyncRequest { timestamp_ms: u64 },
    RouteSyncResponse { peers: Vec<PeerInfo> },
    Ping { seq: u64, timestamp_ms: u64 },
    Pong { seq: u64, timestamp_ms: u64 },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct JoinRequest {
    pub client_endpoint: EndpointId,
    pub client_addrs: Vec<SocketAddr>,
    pub requested_ip: Option<Ipv4Addr>,
    pub hostname: String,
    pub timestamp_ms: u64,
    pub nonce: [u8; 16],
    pub signature: WireSignature,
}

impl JoinRequest {
    pub fn new_unsigned(
        client_endpoint: EndpointId,
        client_addrs: Vec<SocketAddr>,
        requested_ip: Option<Ipv4Addr>,
        hostname: String,
        timestamp_ms: u64,
        nonce: [u8; 16],
    ) -> Self {
        Self {
            client_endpoint,
            client_addrs,
            requested_ip,
            hostname,
            timestamp_ms,
            nonce,
            signature: WireSignature::default(),
        }
    }

    pub fn sign_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Payload<'a> {
            domain: &'static [u8],
            client_endpoint: &'a EndpointId,
            client_addrs: &'a [SocketAddr],
            requested_ip: &'a Option<Ipv4Addr>,
            hostname: &'a str,
            timestamp_ms: u64,
            nonce: &'a [u8; 16],
        }

        let payload = Payload {
            domain: MSG_SIGN_DOMAIN,
            client_endpoint: &self.client_endpoint,
            client_addrs: &self.client_addrs,
            requested_ip: &self.requested_ip,
            hostname: &self.hostname,
            timestamp_ms: self.timestamp_ms,
            nonce: &self.nonce,
        };

        bincode::serialize(&payload).unwrap_or_default()
    }

    pub fn sign(&mut self, identity: &Identity) {
        let bytes = self.sign_bytes();
        self.signature = WireSignature(identity.sign(&bytes));
    }

    pub fn verify(&self) -> Result<()> {
        let bytes = self.sign_bytes();
        verify(&self.client_endpoint, &bytes, self.signature.as_bytes())?;
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct JoinResponse {
    pub success: bool,
    pub assigned_ip: Option<Ipv4Addr>,
    pub subnet_prefix: u8,
    pub host_endpoint: EndpointId,
    pub peers: Vec<PeerInfo>,
    pub error_msg: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    pub peer: PeerInfo,
    pub timestamp_ms: u64,
    pub nonce: [u8; 16],
    pub signature: WireSignature,
}

impl PeerAnnouncement {
    pub fn new_unsigned(
        peer: PeerInfo,
        timestamp_ms: u64,
        nonce: [u8; 16],
    ) -> Self {
        Self {
            peer,
            timestamp_ms,
            nonce,
            signature: WireSignature::default(),
        }
    }

    pub fn sign_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Payload<'a> {
            domain: &'static [u8],
            peer: &'a PeerInfo,
            timestamp_ms: u64,
            nonce: &'a [u8; 16],
        }

        let payload = Payload {
            domain: MSG_SIGN_DOMAIN,
            peer: &self.peer,
            timestamp_ms: self.timestamp_ms,
            nonce: &self.nonce,
        };

        bincode::serialize(&payload).unwrap_or_default()
    }

    pub fn sign(&mut self, identity: &Identity) {
        let bytes = self.sign_bytes();
        self.signature = WireSignature(identity.sign(&bytes));
    }

    pub fn verify(&self) -> Result<()> {
        let bytes = self.sign_bytes();
        verify(&self.peer.endpoint_id, &bytes, self.signature.as_bytes())?;
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PeerLeave {
    pub endpoint_id: EndpointId,
    pub virtual_ip: Ipv4Addr,
    pub timestamp_ms: u64,
    pub nonce: [u8; 16],
    pub signature: WireSignature,
}

impl PeerLeave {
    pub fn new_unsigned(
        endpoint_id: EndpointId,
        virtual_ip: Ipv4Addr,
        timestamp_ms: u64,
        nonce: [u8; 16],
    ) -> Self {
        Self {
            endpoint_id,
            virtual_ip,
            timestamp_ms,
            nonce,
            signature: WireSignature::default(),
        }
    }

    pub fn sign_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Payload<'a> {
            domain: &'static [u8],
            endpoint_id: &'a EndpointId,
            virtual_ip: &'a Ipv4Addr,
            timestamp_ms: u64,
            nonce: &'a [u8; 16],
        }

        let payload = Payload {
            domain: MSG_SIGN_DOMAIN,
            endpoint_id: &self.endpoint_id,
            virtual_ip: &self.virtual_ip,
            timestamp_ms: self.timestamp_ms,
            nonce: &self.nonce,
        };

        bincode::serialize(&payload).unwrap_or_default()
    }

    pub fn sign(&mut self, identity: &Identity) {
        let bytes = self.sign_bytes();
        self.signature = WireSignature(identity.sign(&bytes));
    }

    pub fn verify(&self) -> Result<()> {
        let bytes = self.sign_bytes();
        verify(&self.endpoint_id, &bytes, self.signature.as_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_join_request_sign_verify() {
        let id = Identity::generate();
        let mut req = JoinRequest::new_unsigned(
            id.endpoint_id(),
            vec!["127.0.0.1:4000".parse().unwrap()],
            None,
            "node-alpha".into(),
            1700000000000,
            [1u8; 16],
        );
        req.sign(&id);
        assert!(req.verify().is_ok());

        let mut tampered = req.clone();
        tampered.hostname = "node-tampered".into();
        assert!(tampered.verify().is_err());
    }
}
