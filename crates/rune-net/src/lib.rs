pub mod addr;
pub mod control;
pub mod error;
pub mod events;
pub mod node;
pub mod session;
pub mod vpn;

pub use addr::{
    PeerBook, endpoint_addr_to_ticket, from_iroh_pubkey, ticket_to_endpoint_addr, to_iroh_pubkey,
};
pub use control::ControlProtocol;
pub use error::{NetError, Result};
pub use events::{InboundControl, InboundDatagram, NetEvent};
pub use node::RuneNet;
pub use session::ConnectionManager;
pub use vpn::VpnProtocol;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use iroh_p2p_core::Identity;
    use rune_protocol::{ControlMessage, DatagramPacket};

    #[tokio::test]
    async fn test_p2p_datagram_and_control_exchange() {
        let id_alice = Identity::generate();
        let id_bob = Identity::generate();

        let net_alice = RuneNet::start(id_alice).await.unwrap();
        let net_bob = RuneNet::start(id_bob).await.unwrap();

        // Introduce Alice and Bob to each other using their local EndpointAddr
        net_alice.peer_book().update(net_bob.endpoint().addr());
        net_bob.peer_book().update(net_alice.endpoint().addr());

        // Test 1: Send control message (Ping/Pong)
        tokio::spawn({
            let bob_ctrl = net_bob.inbound_control().clone();
            async move {
                if let Ok(req) = bob_ctrl.recv().await
                    && let ControlMessage::Ping { seq, timestamp_ms } = req.message
                {
                    let _ = req
                        .respond_tx
                        .send(ControlMessage::Pong { seq, timestamp_ms });
                }
            }
        });

        let ping = ControlMessage::Ping {
            seq: 42,
            timestamp_ms: 1000,
        };
        let reply = net_alice
            .send_control_request(net_bob.endpoint_id(), &ping)
            .await
            .unwrap();

        assert_eq!(
            reply,
            ControlMessage::Pong {
                seq: 42,
                timestamp_ms: 1000
            }
        );

        // Test 2: Send unreliable datagram (IP packet)
        let sample_ip_payload = vec![0x45, 0x00, 0x00, 0x14, 0x0a, 0x00, 0x00, 0x01];
        let packet = DatagramPacket::Ipv4(Bytes::from(sample_ip_payload.clone()));

        net_alice
            .send_datagram(net_bob.endpoint_id(), packet)
            .await
            .unwrap();

        // Bob should receive datagram
        let received = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            net_bob.inbound_datagrams().recv(),
        )
        .await
        .expect("timed out waiting for datagram")
        .expect("datagram channel closed");

        assert_eq!(received.sender, net_alice.endpoint_id());
        match received.packet {
            DatagramPacket::Ipv4(data) => assert_eq!(&data[..], &sample_ip_payload[..]),
            other => panic!("expected Ipv4 packet, got {:?}", other),
        }
    }
}
