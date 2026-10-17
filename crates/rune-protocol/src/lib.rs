pub mod codec;
pub mod constants;
pub mod datagram;
pub mod error;
pub mod messages;
pub mod ticket;

pub use codec::{read_control_msg, write_control_msg, MAX_CONTROL_FRAME_SIZE};
pub use constants::{DEFAULT_CIDR, DEFAULT_MTU, RUN_CTRL_ALPN, RUN_VPN_ALPN, TICKET_PREFIX, datagram_flags};
pub use datagram::DatagramPacket;
pub use error::{ProtocolError, Result};
pub use messages::{
    ControlMessage, JoinRequest, JoinResponse, PeerAnnouncement, PeerInfo, PeerLeave,
};
pub use ticket::NetworkTicket;
