pub mod device;
pub mod error;
pub mod mock;
pub mod os_device;

pub use device::{TunConfig, TunDevice, TunDeviceExt};
pub use error::{Result, TunError};
pub use mock::{MockTunDevice, MockTunPeer, create_mock_tun};

#[cfg(feature = "os-tun")]
pub use os_device::OsTunDevice;

/// Helper function to create an OS TUN device if available.
pub fn create_tun(config: TunConfig) -> Result<Box<dyn TunDevice>> {
    #[cfg(feature = "os-tun")]
    {
        match OsTunDevice::create(config) {
            Ok(dev) => Ok(Box::new(dev)),
            Err(e) => {
                tracing::warn!("Failed to create OS TUN device ({}).", e);
                Err(e)
            }
        }
    }
    #[cfg(not(feature = "os-tun"))]
    {
        let _ = config;
        Err(TunError::Unsupported("os-tun feature not enabled".into()))
    }
}
