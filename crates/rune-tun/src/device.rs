use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;

/// Configuration for a virtual TUN interface.
#[derive(Clone, Debug)]
pub struct TunConfig {
    pub name: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "rune0".into(),
            address: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 24,
            mtu: 1360,
        }
    }
}

/// Abstract async Layer-3 TUN interface.
pub trait TunDevice: Send + Sync {
    fn name(&self) -> &str;
    fn address(&self) -> Ipv4Addr;
    fn prefix(&self) -> u8;
    fn mtu(&self) -> u16;

    /// Receive an IP packet from the OS virtual adapter.
    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>>;

    /// Write an IP packet into the OS virtual adapter.
    fn send<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>>;
}
