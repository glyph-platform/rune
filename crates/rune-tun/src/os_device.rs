use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;

use crate::device::{TunConfig, TunDevice};
use crate::error::{TunError, Result};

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

    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.device.recv(buf).await
        })
    }

    fn send<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.device.send(buf).await
        })
    }
}
