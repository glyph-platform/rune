use iroh_p2p_core::EndpointId;
use rune_protocol::{ControlMessage, DatagramPacket, NetworkTicket};
use std::net::SocketAddr;
use tokio::sync::oneshot;

#[derive(Clone, Debug)]
pub struct InboundDatagram {
    pub sender: EndpointId,
    pub packet: DatagramPacket,
}

#[derive(Debug)]
pub struct InboundControl {
    pub sender: EndpointId,
    pub message: ControlMessage,
    pub respond_tx: oneshot::Sender<ControlMessage>,
}

#[derive(Clone, Debug)]
pub enum NetEvent {
    Listening {
        endpoint_id: EndpointId,
        ticket: Box<NetworkTicket>,
    },
    PeerConnected {
        endpoint_id: EndpointId,
        direct_addr: Option<SocketAddr>,
    },
    PeerDisconnected {
        endpoint_id: EndpointId,
    },
}
