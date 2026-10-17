use tokio::io::{AsyncReadExt, AsyncWriteExt};
use crate::error::{ProtocolError, Result};
use crate::messages::ControlMessage;

pub const MAX_CONTROL_FRAME_SIZE: usize = 1024 * 1024; // 1 MB limit

/// Write a framed ControlMessage into an async stream (e.g. QUIC SendStream).
pub async fn write_control_msg<W>(writer: &mut W, msg: &ControlMessage) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let bytes = bincode::serialize(msg)?;
    if bytes.len() > MAX_CONTROL_FRAME_SIZE {
        return Err(ProtocolError::Framing(format!(
            "frame size {} exceeds limit {}",
            bytes.len(),
            MAX_CONTROL_FRAME_SIZE
        )));
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a framed ControlMessage from an async stream (e.g. QUIC RecvStream).
pub async fn read_control_msg<R>(reader: &mut R) -> Result<ControlMessage>
where
    R: AsyncReadExt + Unpin,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    if len > MAX_CONTROL_FRAME_SIZE {
        return Err(ProtocolError::Framing(format!(
            "frame length {} exceeds maximum {}",
            len, MAX_CONTROL_FRAME_SIZE
        )));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let msg: ControlMessage = bincode::deserialize(&buf)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn test_control_frame_roundtrip() {
        let msg = ControlMessage::Ping { seq: 42, timestamp_ms: 123456 };
        let mut buffer = Vec::new();
        write_control_msg(&mut buffer, &msg).await.unwrap();

        let mut cursor = Cursor::new(buffer);
        let decoded = read_control_msg(&mut cursor).await.unwrap();
        assert_eq!(msg, decoded);
    }
}
