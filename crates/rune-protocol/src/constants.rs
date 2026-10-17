//! Protocol constants and identifiers.

/// ALPN for L3 Unreliable QUIC Datagrams data plane.
pub const RUN_VPN_ALPN: &[u8] = b"rune/vpn/1";

/// ALPN for Reliable QUIC bidirectional streams control plane.
pub const RUN_CTRL_ALPN: &[u8] = b"rune/ctrl/1";

/// Ticket string prefix.
pub const TICKET_PREFIX: &str = "rune-net:v1:";

/// Default Virtual MTU to avoid any WAN UDP fragmentation.
pub const DEFAULT_MTU: u16 = 1360;

/// Default Virtual Subnet CIDR.
pub const DEFAULT_CIDR: &str = "10.0.0.0/24";

/// Datagram payload flags.
pub mod datagram_flags {
    pub const IPV4: u8 = 0x01;
    pub const IPV6: u8 = 0x02;
    pub const PING: u8 = 0x03;
    pub const PONG: u8 = 0x04;
}
