//! TFTP for PXE boot. Only Unix has a real implementation; on other platforms no server opens.

#[cfg(unix)]
mod imp;
#[cfg(unix)]
pub use imp::Server;

#[cfg(not(unix))]
mod stub;
#[cfg(not(unix))]
pub use stub::Server;
