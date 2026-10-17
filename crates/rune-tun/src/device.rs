use std::future::Future;
use std::net::Ipv4Addr;
use std::task::{Context, Poll};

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

    /// Poll receive an IP packet from the OS virtual adapter.
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<std::io::Result<usize>>;

    /// Poll write an IP packet into the OS virtual adapter.
    fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>>;
}

/// Zero-allocation asynchronous extension methods for `TunDevice`.
pub trait TunDeviceExt: TunDevice {
    /// Receive an IP packet from the OS virtual adapter without heap boxing.
    #[inline]
    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = std::io::Result<usize>> + Send + 'a
    where
        Self: Sync,
    {
        std::future::poll_fn(move |cx| self.poll_recv(cx, buf))
    }

    /// Write an IP packet into the OS virtual adapter without heap boxing.
    #[inline]
    fn send<'a>(&'a self, buf: &'a [u8]) -> impl Future<Output = std::io::Result<usize>> + Send + 'a
    where
        Self: Sync,
    {
        std::future::poll_fn(move |cx| self.poll_send(cx, buf))
    }
}

impl<T: ?Sized + TunDevice> TunDeviceExt for T {}

impl dyn TunDevice + '_ {
    /// Receive an IP packet from the OS virtual adapter without heap boxing.
    #[inline]
    pub fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = std::io::Result<usize>> + Send + 'a {
        std::future::poll_fn(move |cx| self.poll_recv(cx, buf))
    }

    /// Write an IP packet into the OS virtual adapter without heap boxing.
    #[inline]
    pub fn send<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> impl Future<Output = std::io::Result<usize>> + Send + 'a {
        std::future::poll_fn(move |cx| self.poll_send(cx, buf))
    }
}
