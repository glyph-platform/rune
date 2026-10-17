use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use rune_protocol::{ControlMessage, RUN_CTRL_ALPN, read_control_msg, write_control_msg};

use crate::addr::{PeerBook, from_iroh_pubkey};
use crate::error::{NetError, Result};
use crate::events::InboundControl;

#[derive(Clone, Debug)]
pub struct ControlProtocol {
    inbound_tx: async_channel::Sender<InboundControl>,
    peer_book: PeerBook,
}

impl ControlProtocol {
    pub fn new(inbound_tx: async_channel::Sender<InboundControl>, peer_book: PeerBook) -> Self {
        Self {
            inbound_tx,
            peer_book,
        }
    }

    /// Dial peer and exchange a single request/response ControlMessage.
    pub async fn send_request(
        &self,
        endpoint: &iroh::Endpoint,
        peer: iroh_p2p_core::EndpointId,
        request: &ControlMessage,
    ) -> Result<ControlMessage> {
        let addr = self.peer_book.get_or_create(peer)?;
        let conn = endpoint
            .connect(addr, RUN_CTRL_ALPN)
            .await
            .map_err(|e| NetError::Connect(e.to_string()))?;

        // Learn path addresses
        for path in conn.paths().iter() {
            match path.remote_addr() {
                iroh::TransportAddr::Ip(ip) => self.peer_book.add_ip(peer, *ip),
                iroh::TransportAddr::Relay(relay) => self.peer_book.add_relay(peer, relay.clone()),
                _ => {}
            }
        }

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;

        write_control_msg(&mut send, request).await?;
        let resp = read_control_msg(&mut recv).await?;
        Ok(resp)
    }
}

impl ProtocolHandler for ControlProtocol {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let remote = from_iroh_pubkey(connection.remote_id());
        tracing::debug!(peer = %remote, "accepted control stream connection");

        // Learn path addresses from connection
        for path in connection.paths().iter() {
            match path.remote_addr() {
                iroh::TransportAddr::Ip(ip) => self.peer_book.add_ip(remote, *ip),
                iroh::TransportAddr::Relay(relay) => {
                    self.peer_book.add_relay(remote, relay.clone())
                }
                _ => {}
            }
        }

        let inbound_tx = self.inbound_tx.clone();

        tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let inbound_tx = inbound_tx.clone();
                tokio::spawn(async move {
                    match read_control_msg(&mut recv).await {
                        Ok(msg) => {
                            let (respond_tx, respond_rx) = tokio::sync::oneshot::channel();
                            let ctrl = InboundControl {
                                sender: remote,
                                message: msg,
                                respond_tx,
                            };
                            if inbound_tx.send(ctrl).await.is_ok()
                                && let Ok(response) = respond_rx.await
                            {
                                let _ = write_control_msg(&mut send, &response).await;
                            }
                        }
                        Err(e) => {
                            tracing::debug!(peer = %remote, %e, "control stream read error");
                        }
                    }
                });
            }
        });

        Ok(())
    }
}
