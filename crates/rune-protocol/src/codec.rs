use crate::error::{ProtocolError, Result};
use crate::messages::ControlMessage;
use tokio::io::{AsyncRead, AsyncWrite};

pub const MAX_CONTROL_FRAME_SIZE: usize = 1024 * 1024; // 1 MB limit

/// Write a framed ControlMessage into an async stream (e.g. QUIC SendStream).
pub async fn write_control_msg<W>(writer: &mut W, msg: &ControlMessage) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    iroh_p2p_core::framing::write_bincode_msg(writer, msg)
        .await
        .map_err(|e| ProtocolError::Framing(e.to_string()))
}

/// Read a framed ControlMessage from an async stream (e.g. QUIC RecvStream).
pub async fn read_control_msg<R>(reader: &mut R) -> Result<ControlMessage>
where
    R: AsyncRead + Unpin,
{
    iroh_p2p_core::framing::read_bincode_msg(reader, MAX_CONTROL_FRAME_SIZE)
        .await
        .map_err(|e| ProtocolError::Framing(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn test_control_frame_roundtrip() {
        let msg = ControlMessage::Ping {
            seq: 42,
            timestamp_ms: 123456,
        };
        let mut buffer = Vec::new();
        write_control_msg(&mut buffer, &msg).await.unwrap();

        let mut cursor = Cursor::new(buffer);
        let decoded = read_control_msg(&mut cursor).await.unwrap();
        assert_eq!(msg, decoded);
    }
}
