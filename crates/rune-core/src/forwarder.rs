use std::sync::Arc;
use bytes::Bytes;
use rune_net::RuneNet;
use rune_protocol::DatagramPacket;
use rune_tun::TunDevice;
use tokio_util::sync::CancellationToken;

use crate::packet::parse_ipv4_endpoints;
use crate::router::CryptokeyRouter;

pub struct PacketForwarder {
    cancel_token: CancellationToken,
}

impl PacketForwarder {
    pub fn spawn(
        tun: Arc<dyn TunDevice>,
        net: Arc<RuneNet>,
        router: CryptokeyRouter,
    ) -> Self {
        let cancel_token = CancellationToken::new();

        // Task 1: TUN -> Egress Routing -> Mesh Datagrams
        let cancel_egress = cancel_token.clone();
        let tun_egress = tun.clone();
        let net_egress = net.clone();
        let router_egress = router.clone();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                tokio::select! {
                    _ = cancel_egress.cancelled() => break,
                    recv_res = tun_egress.recv(&mut buf) => {
                        match recv_res {
                            Ok(n) if n > 0 => {
                                let packet_bytes = &buf[..n];
                                if let Some((_src, dst)) = parse_ipv4_endpoints(packet_bytes) {
                                    if let Some(target_peer) = router_egress.lookup(dst) {
                                        let datagram = DatagramPacket::Ipv4(Bytes::copy_from_slice(packet_bytes));
                                        if let Err(e) = net_egress.send_datagram(target_peer, datagram).await {
                                            tracing::trace!(%target_peer, %e, "failed to send datagram to peer");
                                        }
                                    } else {
                                        tracing::trace!(%dst, "packet dropped: no cryptokey route");
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(e) => {
                                tracing::debug!(%e, "TUN recv ended");
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Task 2: Mesh Datagrams -> Ingress Anti-spoofing -> TUN
        let cancel_ingress = cancel_token.clone();
        let tun_ingress = tun;
        let net_ingress = net;
        let router_ingress = router;

        tokio::spawn(async move {
            let inbound = net_ingress.inbound_datagrams().clone();
            loop {
                tokio::select! {
                    _ = cancel_ingress.cancelled() => break,
                    item = inbound.recv() => {
                        match item {
                            Ok(datagram) => {
                                match datagram.packet {
                                    DatagramPacket::Ipv4(payload) => {
                                        if let Some((src, _dst)) = parse_ipv4_endpoints(&payload) {
                                            if router_ingress.verify_ingress(datagram.sender, src) {
                                                let _ = tun_ingress.send(&payload).await;
                                            } else {
                                                tracing::warn!(
                                                    sender = %datagram.sender,
                                                    src = %src,
                                                    "INGRESS ANTI-SPOOFING DROP: unauthorized virtual source IP"
                                                );
                                            }
                                        }
                                    }
                                    DatagramPacket::Ping { seq, timestamp_ms } => {
                                        let pong = DatagramPacket::Pong { seq, timestamp_ms };
                                        let _ = net_ingress.send_datagram(datagram.sender, pong).await;
                                    }
                                    _ => {}
                                }
                            }
                            Err(_) => break, // Channel closed
                        }
                    }
                }
            }
        });

        Self { cancel_token }
    }

    pub fn stop(&self) {
        self.cancel_token.cancel();
    }
}
