use bytes::Bytes;
use rune_net::{InboundDatagram, RuneNet};
use rune_protocol::{DatagramPacket, datagram_flags};
use rune_tun::TunDevice;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::packet::parse_ipv4_endpoints;
use crate::router::CryptokeyRouter;

pub struct PacketForwarder {
    cancel_token: CancellationToken,
}

impl PacketForwarder {
    pub fn spawn(tun: Arc<dyn TunDevice>, net: Arc<RuneNet>, router: CryptokeyRouter) -> Self {
        let cancel_token = CancellationToken::new();

        // Task 1: TUN -> Egress Routing -> Mesh Datagrams
        let cancel_egress = cancel_token.clone();
        let tun_egress = tun.clone();
        let net_egress = net.clone();
        let router_egress = router.clone();

        tokio::spawn(async move {
            // Pre-frame buffer: [0] = datagram flag, [1..] = IP packet
            let mut packet_buf = vec![0u8; 2048];
            packet_buf[0] = datagram_flags::IPV4;

            loop {
                tokio::select! {
                    biased;
                    _ = cancel_egress.cancelled() => break,
                    recv_res = tun_egress.recv(&mut packet_buf[1..]) => {
                        match recv_res {
                            Ok(n) if n > 0 => {
                                let ip_bytes = &packet_buf[1..1 + n];
                                if let Some((_src, dst)) = parse_ipv4_endpoints(ip_bytes) {
                                    if let Some(target_peer) = router_egress.lookup(dst) {
                                        // Single memory copy into wire format (flag byte + IP payload)
                                        let wire_bytes = Bytes::copy_from_slice(&packet_buf[..1 + n]);
                                        // Fast non-blocking send (does not block TUN read loop on handshakes)
                                        net_egress.send_fast_datagram(target_peer, wire_bytes);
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
                    biased;
                    _ = cancel_ingress.cancelled() => break,
                    item = inbound.recv() => {
                        let Ok(first) = item else { break };
                        handle_inbound(first, &router_ingress, &tun_ingress, &net_ingress).await;

                        // Burst batch draining: drain already-queued packets without re-suspending
                        while let Ok(next) = inbound.try_recv() {
                            handle_inbound(next, &router_ingress, &tun_ingress, &net_ingress).await;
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

async fn handle_inbound(
    datagram: InboundDatagram,
    router: &CryptokeyRouter,
    tun: &Arc<dyn TunDevice>,
    net: &Arc<RuneNet>,
) {
    match datagram.packet {
        DatagramPacket::Ipv4(payload) => {
            if let Some((src, _dst)) = parse_ipv4_endpoints(&payload) {
                if router.verify_ingress(datagram.sender, src) {
                    let _ = tun.send(&payload).await;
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
            let _ = net.send_datagram(datagram.sender, pong).await;
        }
        _ => {}
    }
}
