use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use async_channel::{Receiver, Sender};

use crate::device::{TunConfig, TunDevice};

/// An in-memory TUN device for testing without kernel drivers or admin privileges.
pub struct MockTunDevice {
    config: TunConfig,
    rx_from_peer: Receiver<Vec<u8>>,
    tx_to_peer: Sender<Vec<u8>>,
}

/// The counterpart peer representing simulated OS applications communicating through the Mock TUN.
pub struct MockTunPeer {
    tx_to_tun: Sender<Vec<u8>>,
    rx_from_tun: Receiver<Vec<u8>>,
}

impl MockTunPeer {
    /// Simulate OS/Application sending an IP packet into the TUN interface.
    pub async fn inject_packet(&self, packet: Vec<u8>) -> std::io::Result<()> {
        self.tx_to_tun
            .send(packet)
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
    }

    /// Read an IP packet that was delivered to the virtual interface.
    pub async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
        self.rx_from_tun
            .recv()
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
    }
}

pub fn create_mock_tun(config: TunConfig) -> (MockTunDevice, MockTunPeer) {
    let (tx_to_peer, rx_from_tun) = async_channel::bounded(256);
    let (tx_to_tun, rx_from_peer) = async_channel::bounded(256);

    let dev = MockTunDevice {
        config,
        rx_from_peer,
        tx_to_peer,
    };
    let peer = MockTunPeer {
        tx_to_tun,
        rx_from_tun,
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

    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            match self.rx_from_peer.recv().await {
                Ok(packet) => {
                    let len = packet.len().min(buf.len());
                    buf[..len].copy_from_slice(&packet[..len]);
                    Ok(len)
                }
                Err(e) => Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                )),
            }
        })
    }

    fn send<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.tx_to_peer
                .send(buf.to_vec())
                .await
                .map(|_| buf.len())
                .map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string())
                })
        })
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
