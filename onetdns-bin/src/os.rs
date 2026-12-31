pub(crate) mod localtime;
pub(crate) mod mac;
pub(crate) mod net;
#[cfg(target_os = "linux")]
pub(crate) mod privdrop;
#[cfg(windows)]
pub(crate) mod service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod service_unix;
pub(crate) mod shutdown;
