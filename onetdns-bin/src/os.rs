//! Operating system integration: services, signals, privileges, local time, network settings.

pub(crate) mod localtime;
/// Hardware addresses and vendor lookup.
pub(crate) mod mac;
/// OS DNS settings and firewall changes.
pub(crate) mod net;
#[cfg(target_os = "linux")]
/// Dropping privileges.
pub(crate) mod privdrop;
#[cfg(windows)]
/// Windows service registration and execution.
pub(crate) mod service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
/// systemd and launchd registration.
pub(crate) mod service_unix;
/// The shutdown signal.
pub(crate) mod shutdown;
