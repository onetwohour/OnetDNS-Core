#[cfg(unix)]
mod imp;
#[cfg(unix)]
pub use imp::Server;

#[cfg(not(unix))]
mod stub;
#[cfg(not(unix))]
pub use stub::Server;
