pub mod error;
pub mod forwarder;
pub mod host;
pub mod ip_pool;
pub mod packet;
pub mod peer;
pub mod router;

pub use error::{CoreError, Result};
pub use forwarder::PacketForwarder;
pub use host::HostCoordinator;
pub use ip_pool::IpPool;
pub use packet::{create_test_ipv4_icmp_packet, is_ipv4, parse_ipv4_endpoints};
pub use peer::PeerNode;
pub use router::CryptokeyRouter;

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_p2p_core::Identity;
    use rune_net::RuneNet;
    use rune_tun::{TunConfig, create_mock_tun};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;

    fn loopback_addrs(net: &RuneNet) -> Vec<SocketAddr> {
        net.endpoint()
            .bound_sockets()
            .into_iter()
            .map(|socket| {
                let ip = match socket.ip() {
                    IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                    ip => ip,
                };
                SocketAddr::new(ip, socket.port())
            })
            .collect()
    }

    #[tokio::test]
    async fn test_end_to_end_mesh_vpn() {
        // --- 1. Alice (Host) ---
        let alice_id = Identity::generate();
        let alice_net = Arc::new(RuneNet::start(alice_id.clone()).await.unwrap());
        let alice_router = CryptokeyRouter::new();

        let alice_ip_pool = IpPool::new("10.0.0.0/24", alice_id.endpoint_id(), None).unwrap();
        let alice_host_ip = alice_ip_pool.host_ip(); // 10.0.0.1

        let alice_tun_cfg = TunConfig {
            name: "mock-alice".into(),
            address: alice_host_ip,
            prefix: 24,
            mtu: 1360,
        };
        let (alice_tun, alice_os) = create_mock_tun(alice_tun_cfg);
        let alice_tun_arc: Arc<dyn rune_tun::TunDevice> = Arc::new(alice_tun);

        let alice_coord =
            HostCoordinator::new(alice_net.clone(), alice_router.clone(), alice_ip_pool);
        alice_coord.start();

        let _alice_forwarder =
            PacketForwarder::spawn(alice_tun_arc, alice_net.clone(), alice_router.clone());

        // Alice creates network ticket
        let mut ticket = alice_net
            .ticket("Rune-Test-Mesh", "10.0.0.0/24", [42u8; 16])
            .unwrap();
        // In local unit tests, connect directly via local loopback without external relay
        ticket.0.relay_url = None;
        ticket.0.direct_addrs = loopback_addrs(&alice_net);
        assert!(!ticket.0.direct_addrs.is_empty());
        ticket.sign(&alice_id).unwrap();

        // --- 2. Bob (Joining Node) ---
        let bob_id = Identity::generate();
        let bob_net = Arc::new(RuneNet::start(bob_id.clone()).await.unwrap());
        let bob_router = CryptokeyRouter::new();

        // Bob joins network using Alice's ticket
        let bob_peer = PeerNode::join(
            &bob_id,
            bob_net.clone(),
            bob_router.clone(),
            ticket,
            "bob-node".into(),
        )
        .await
        .unwrap();

        assert_eq!(bob_peer.assigned_ip(), Ipv4Addr::new(10, 0, 0, 2));

        let bob_tun_cfg = TunConfig {
            name: "mock-bob".into(),
            address: bob_peer.assigned_ip(),
            prefix: bob_peer.subnet_prefix(),
            mtu: 1360,
        };
        let (bob_tun, bob_os) = create_mock_tun(bob_tun_cfg);
        let bob_tun_arc: Arc<dyn rune_tun::TunDevice> = Arc::new(bob_tun);

        let _bob_forwarder =
            PacketForwarder::spawn(bob_tun_arc, bob_net.clone(), bob_router.clone());

        // --- 3. Alice sends IP packet (Ping) to Bob (10.0.0.2) ---
        let ping_packet = create_test_ipv4_icmp_packet(alice_host_ip, bob_peer.assigned_ip(), 1);
        alice_os.inject_packet(ping_packet.clone()).await.unwrap();

        // Bob's OS should receive packet from virtual TUN!
        let bob_received =
            tokio::time::timeout(std::time::Duration::from_secs(5), bob_os.read_packet())
                .await
                .expect("timed out waiting for Bob to receive packet")
                .expect("Bob TUN channel closed");

        assert_eq!(bob_received, ping_packet);

        // --- 4. Bob replies with Pong packet to Alice (10.0.0.1) ---
        let pong_packet = create_test_ipv4_icmp_packet(bob_peer.assigned_ip(), alice_host_ip, 1);
        bob_os.inject_packet(pong_packet.clone()).await.unwrap();

        // Alice's OS should receive packet from virtual TUN!
        let alice_received =
            tokio::time::timeout(std::time::Duration::from_secs(5), alice_os.read_packet())
                .await
                .expect("timed out waiting for Alice to receive packet")
                .expect("Alice TUN channel closed");

        assert_eq!(alice_received, pong_packet);

        // Cleanup
        alice_coord.stop();
        bob_peer.stop();
    }
}
