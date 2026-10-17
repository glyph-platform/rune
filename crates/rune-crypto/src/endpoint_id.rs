use std::fmt;
use std::str::FromStr;
use serde::{Deserialize, Serialize};
use crate::error::{CryptoError, Result};

/// Unique 32-byte Ed25519 public key identifier for a node.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct EndpointId(pub [u8; 32]);

impl EndpointId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != 32 {
            return Err(CryptoError::PublicKey);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in &self.0 {
            use std::fmt::Write;
            let _ = write!(s, "{:02x}", b);
        }
        s
    }

    pub fn short_hex(&self) -> String {
        let full = self.to_hex();
        format!("{}...{}", &full[0..6], &full[58..64])
    }
}

impl fmt::Display for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            write!(f, "{}", self.short_hex())
        } else {
            write!(f, "{}", self.to_hex())
        }
    }
}

impl fmt::Debug for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EndpointId({})", self.short_hex())
    }
}

impl FromStr for EndpointId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.len() != 64 {
            return Err(CryptoError::PublicKey);
        }
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| CryptoError::PublicKey)?;
        }
        Ok(Self(bytes))
    }
}

impl From<[u8; 32]> for EndpointId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<EndpointId> for [u8; 32] {
    fn from(id: EndpointId) -> Self {
        id.0
    }
}
