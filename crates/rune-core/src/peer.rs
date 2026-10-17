use std::net::Ipv4Addr;
use std::sync::Arc;
use rand::RngCore;

use rune_crypto::Identity;
use rune_net::RuneNet;
use rune_protocol::{ControlMessage, JoinRequest, NetworkTicket};
use tokio_util::sync::CancellationToken;

use crate::error::{CoreError, Result};
use crate::router::CryptokeyRouter;

pub struct PeerNode {
    assigned_ip: Ipv4Addr,
    subnet_prefix: u8,
    cancel_token: CancellationToken,
}

impl PeerNode {
    pub async fn join(
        identity: &Identity,
        net: Arc<RuneNet>,
        router: CryptokeyRouter,
        ticket: NetworkTicket,
        hostname: String,
    ) -> Result<Self> {
        // 1. Verify ticket validity
        ticket.verify()?;

        let host_id = ticket.host_endpoint;

        // 2. Add host to PeerBook
        let host_endpoint_addr = rune_net::ticket_to_endpoint_addr(&ticket)?;
        net.peer_book().update(host_endpoint_addr);

        // 3. Prepare JoinRequest
        let my_id = identity.endpoint_id();
        let my_addr = net.endpoint().addr();
        let direct_addrs: Vec<_> = my_addr.ip_addrs().copied().collect();

        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let mut req = JoinRequest::new_unsigned(
            my_id,
            direct_addrs,
            None,
            hostname,
            now,
            nonce,
        );
        req.sign(identity);

        // 4. Send JoinRequest to Host
        let response = net
            .send_control_request(host_id, &ControlMessage::JoinRequest(req))
            .await?;

        let join_resp = match response {
            ControlMessage::JoinResponse(resp) => resp,
            other => {
                return Err(CoreError::JoinRejected(format!(
                    "unexpected response message: {:?}",
                    other
                )));
            }
        };

        if !join_resp.success {
            return Err(CoreError::JoinRejected(
                join_resp
                    .error_msg
                    .unwrap_or_else(|| "unknown host rejection".into()),
            ));
        }

        let assigned_ip = join_resp
            .assigned_ip
            .ok_or_else(|| CoreError::JoinRejected("host did not assign an IP".into()))?;

        // 5. Populate local router with host virtual IP (first IP in CIDR)
        let network: ipnet::Ipv4Net = ticket
            .network_cidr
            .parse()
            .unwrap_or_else(|_| "10.0.0.0/24".parse().unwrap());
        let host_ip = network.hosts().next().unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
        router.add_route(host_id, host_ip);

        // Populate router and PeerBook with all other active peers in the mesh
        for peer in join_resp.peers {
            if peer.endpoint_id != my_id {
                router.add_route(peer.endpoint_id, peer.virtual_ip);
                let _ = net.peer_book().update_raw(
                    peer.endpoint_id,
                    peer.relay_url.as_deref(),
                    &peer.direct_addrs,
                );
            }
        }

        // 6. Spawn background listener for route updates (Announcements, Leaves)
        let cancel_token = CancellationToken::new();
        let cancel = cancel_token.clone();
        let net_clone = net.clone();
        let router_clone = router.clone();

        tokio::spawn(async move {
            let ctrl_rx = net_clone.inbound_control().clone();
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    item = ctrl_rx.recv() => {
                        let Ok(inbound) = item else { break };
                        match inbound.message {
                            ControlMessage::PeerAnnouncement(ann) => {
                                if ann.verify().is_ok() {
                                    let p = ann.peer;
                                    if p.endpoint_id != my_id {
                                        router_clone.add_route(p.endpoint_id, p.virtual_ip);
                                        let _ = net_clone.peer_book().update_raw(
                                            p.endpoint_id,
                                            p.relay_url.as_deref(),
                                            &p.direct_addrs,
                                        );
                                    }
                                }
                            }
                            ControlMessage::PeerLeave(leave) => {
                                if leave.verify().is_ok() {
                                    router_clone.remove_peer(leave.endpoint_id);
                                }
                            }
                            ControlMessage::Ping { seq, timestamp_ms } => {
                                let _ = inbound.respond_tx.send(ControlMessage::Pong { seq, timestamp_ms });
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok(Self {
            assigned_ip,
            subnet_prefix: join_resp.subnet_prefix,
            cancel_token,
        })
    }

    pub fn assigned_ip(&self) -> Ipv4Addr {
        self.assigned_ip
    }

    pub fn subnet_prefix(&self) -> u8 {
        self.subnet_prefix
    }

    pub fn stop(&self) {
        self.cancel_token.cancel();
    }
}
