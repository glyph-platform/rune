use crate::device::{TunConfig, TunDevice};
use crate::error::{Result, TunError};
use std::net::Ipv4Addr;

#[cfg(feature = "os-tun")]
pub struct OsTunDevice {
    config: TunConfig,
    device: tun_rs::AsyncDevice,
}

#[cfg(feature = "os-tun")]
impl OsTunDevice {
    pub fn create(config: TunConfig) -> Result<Self> {
        let dev = tun_rs::DeviceBuilder::new()
            .name(&config.name)
            .ipv4(config.address, config.prefix, None)
            .mtu(config.mtu)
            .build_async()
            .map_err(|e| TunError::Creation(e.to_string()))?;

        Ok(Self {
            config,
            device: dev,
        })
    }
}

#[cfg(feature = "os-tun")]
impl TunDevice for OsTunDevice {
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

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.device.poll_recv(cx, buf)
    }

    fn poll_send(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.device.poll_send(cx, buf)
    }
}

#[cfg(feature = "os-tun")]
impl OsTunDevice {
    pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_recv(cx, buf)).await
    }

    pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_send(cx, buf)).await
    }
}
