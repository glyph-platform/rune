use parking_lot::Mutex;
use std::net::Ipv4Addr;
use std::task::{Context, Poll};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::device::{TunConfig, TunDevice};

/// An in-memory TUN device for testing without kernel drivers or admin privileges.
pub struct MockTunDevice {
    config: TunConfig,
    rx_from_peer: Mutex<UnboundedReceiver<Vec<u8>>>,
    tx_to_peer: UnboundedSender<Vec<u8>>,
}

/// The counterpart peer representing simulated OS applications communicating through the Mock TUN.
pub struct MockTunPeer {
    tx_to_tun: UnboundedSender<Vec<u8>>,
    rx_from_tun: tokio::sync::Mutex<UnboundedReceiver<Vec<u8>>>,
}

impl MockTunPeer {
    /// Simulate OS/Application sending an IP packet into the TUN interface.
    pub async fn inject_packet(&self, packet: Vec<u8>) -> std::io::Result<()> {
        self.tx_to_tun
            .send(packet)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
    }

    /// Read an IP packet that was delivered to the virtual interface.
    pub async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
        let mut rx = self.rx_from_tun.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "mock tun closed"))
    }
}

pub fn create_mock_tun(config: TunConfig) -> (MockTunDevice, MockTunPeer) {
    let (tx_to_peer, rx_from_tun) = unbounded_channel();
    let (tx_to_tun, rx_from_peer) = unbounded_channel();

    let dev = MockTunDevice {
        config,
        rx_from_peer: Mutex::new(rx_from_peer),
        tx_to_peer,
    };
    let peer = MockTunPeer {
        tx_to_tun,
        rx_from_tun: tokio::sync::Mutex::new(rx_from_tun),
    };
    (dev, peer)
}

impl TunDevice for MockTunDevice {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn address(&self) -> Ipv4Addr {
        self.config.address
    }

    fn prefix(&self) -> u8 {
        self.config.prefix
    }

    fn mtu(&self) -> u16 {
        self.config.mtu
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<std::io::Result<usize>> {
        let mut rx = self.rx_from_peer.lock();
        match rx.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                let len = packet.len().min(buf.len());
                buf[..len].copy_from_slice(&packet[..len]);
                Poll::Ready(Ok(len))
            }
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mock tun receiver closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.tx_to_peer.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mock tun peer closed",
            ))),
        }
    }
}

impl MockTunDevice {
    pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_recv(cx, buf)).await
    }

    pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_send(cx, buf)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mock_tun_roundtrip() {
        let config = TunConfig::default();
        let (tun, peer) = create_mock_tun(config);

        let test_packet = vec![0x45, 0x00, 0x12, 0x34];
        peer.inject_packet(test_packet.clone()).await.unwrap();

        let mut read_buf = vec![0u8; 1500];
        let n = tun.recv(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf[..n], &test_packet[..]);

        let out_packet = vec![0x45, 0x00, 0x56, 0x78];
        tun.send(&out_packet).await.unwrap();

        let recv_by_peer = peer.read_packet().await.unwrap();
        assert_eq!(recv_by_peer, out_packet);
    }
}
