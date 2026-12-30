//! TFTP for platforms without safe file access relative to a directory handle.

use std::net::SocketAddr;
use std::path::Path;

use onetdns_core::signal::Signal;
use onetdns_core::IpNet;

pub enum Server {}

impl Server {
    pub fn open(
        _root: &Path,
        _listen: SocketAddr,
        _read_allow: Vec<IpNet>,
        _writable: bool,
        _write_allow: Vec<IpNet>,
        _allow_overwrite: bool,
    ) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "The TFTP server cannot start because this operating system does not support safe TFTP file access",
        ))
    }

    pub fn run(&self, _shutdown: &Signal) {
        match *self {}
    }
}
