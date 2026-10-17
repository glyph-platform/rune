use std::net::Ipv4Addr;

/// Extract source and destination IPv4 addresses from raw packet bytes.
#[inline]
pub fn parse_ipv4_endpoints(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 {
        return None;
    }
    // Check IPv4 version (high 4 bits)
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Some((src, dst))
}

/// Determine whether a raw IP packet is IPv4 or IPv6.
pub fn is_ipv4(packet: &[u8]) -> bool {
    !packet.is_empty() && (packet[0] >> 4) == 4
}

pub fn is_ipv6(packet: &[u8]) -> bool {
    !packet.is_empty() && (packet[0] >> 4) == 6
}

/// Helper to create a minimal synthetic ICMP echo request (ping) packet for testing.
pub fn create_test_ipv4_icmp_packet(src: Ipv4Addr, dst: Ipv4Addr, seq: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 28]; // 20 bytes IP header + 8 bytes ICMP
    // Version & IHL
    packet[0] = 0x45;
    // Total length
    packet[2] = 0;
    packet[3] = 28;
    // TTL
    packet[8] = 64;
    // Protocol: ICMP (1)
    packet[9] = 1;
    // Src IP
    packet[12..16].copy_from_slice(&src.octets());
    // Dst IP
    packet[16..20].copy_from_slice(&dst.octets());

    // ICMP Echo Request
    packet[20] = 8; // Type: Echo Request
    packet[21] = 0; // Code: 0
    // Seq
    packet[26..28].copy_from_slice(&seq.to_be_bytes());

    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv4_endpoints() {
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let packet = create_test_ipv4_icmp_packet(src, dst, 1);

        assert!(is_ipv4(&packet));
        let (parsed_src, parsed_dst) = parse_ipv4_endpoints(&packet).unwrap();
        assert_eq!(parsed_src, src);
        assert_eq!(parsed_dst, dst);
    }
}
