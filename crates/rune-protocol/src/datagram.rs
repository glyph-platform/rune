use crate::constants::datagram_flags;
use crate::error::{ProtocolError, Result};
use bytes::{Bytes, BytesMut};

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DatagramPacket {
    Ipv4(Bytes),
    Ipv6(Bytes),
    Ping { seq: u64, timestamp_ms: u64 },
    Pong { seq: u64, timestamp_ms: u64 },
}

impl DatagramPacket {
    /// Encode datagram packet to Bytes with leading flag byte.
    pub fn encode(&self) -> Bytes {
        match self {
            Self::Ipv4(packet) => {
                let mut buf = BytesMut::with_capacity(1 + packet.len());
                buf.extend_from_slice(&[datagram_flags::IPV4]);
                buf.extend_from_slice(packet);
                buf.freeze()
            }
            Self::Ipv6(packet) => {
                let mut buf = BytesMut::with_capacity(1 + packet.len());
                buf.extend_from_slice(&[datagram_flags::IPV6]);
                buf.extend_from_slice(packet);
                buf.freeze()
            }
            Self::Ping { seq, timestamp_ms } => {
                let mut buf = BytesMut::with_capacity(17);
                buf.extend_from_slice(&[datagram_flags::PING]);
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(&timestamp_ms.to_be_bytes());
                buf.freeze()
            }
            Self::Pong { seq, timestamp_ms } => {
                let mut buf = BytesMut::with_capacity(17);
                buf.extend_from_slice(&[datagram_flags::PONG]);
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(&timestamp_ms.to_be_bytes());
                buf.freeze()
            }
        }
    }

    /// Create framed datagram bytes directly from an IPv4 payload slice.
    #[inline]
    pub fn encode_ipv4_slice(payload: &[u8]) -> Bytes {
        let mut buf = BytesMut::with_capacity(1 + payload.len());
        buf.extend_from_slice(&[datagram_flags::IPV4]);
        buf.extend_from_slice(payload);
        buf.freeze()
    }

    /// Decode datagram packet from raw Bytes.
    pub fn decode(data: Bytes) -> Result<Self> {
        if data.is_empty() {
            return Err(ProtocolError::Other("empty datagram".into()));
        }

        let flag = data[0];
        let payload = data.slice(1..);

        match flag {
            datagram_flags::IPV4 => Ok(Self::Ipv4(payload)),
            datagram_flags::IPV6 => Ok(Self::Ipv6(payload)),
            datagram_flags::PING => {
                if payload.len() < 16 {
                    return Err(ProtocolError::Other("truncated ping datagram".into()));
                }
                let seq = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let ts = u64::from_be_bytes(payload[8..16].try_into().unwrap());
                Ok(Self::Ping {
                    seq,
                    timestamp_ms: ts,
                })
            }
            datagram_flags::PONG => {
                if payload.len() < 16 {
                    return Err(ProtocolError::Other("truncated pong datagram".into()));
                }
                let seq = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let ts = u64::from_be_bytes(payload[8..16].try_into().unwrap());
                Ok(Self::Pong {
                    seq,
                    timestamp_ms: ts,
                })
            }
            other => Err(ProtocolError::Other(format!(
                "unknown datagram flag: 0x{other:02x}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_datagram_ipv4_roundtrip() {
        let raw_ip = vec![0x45, 0x00, 0x00, 0x28, 0x01, 0x02, 0x03, 0x04];
        let packet = DatagramPacket::Ipv4(Bytes::from(raw_ip.clone()));
        let encoded = packet.encode();
        assert_eq!(encoded[0], datagram_flags::IPV4);
        assert_eq!(&encoded[1..], &raw_ip[..]);

        let decoded = DatagramPacket::decode(encoded).unwrap();
        assert_eq!(decoded, packet);
    }

    #[test]
    fn test_datagram_ping_roundtrip() {
        let packet = DatagramPacket::Ping {
            seq: 99,
            timestamp_ms: 123456789,
        };
        let encoded = packet.encode();
        let decoded = DatagramPacket::decode(encoded).unwrap();
        assert_eq!(decoded, packet);
    }
}
