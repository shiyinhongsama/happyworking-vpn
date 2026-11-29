#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod stub;
mod transaction;

#[cfg(target_os = "linux")]
pub use linux::LinuxNetworkBackend;
#[cfg(target_os = "windows")]
pub use windows::WindowsNetworkBackend;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub use stub::UnsupportedNetworkBackend;
pub use transaction::{NetworkBackend, NetworkOperation, NetworkTransaction};
