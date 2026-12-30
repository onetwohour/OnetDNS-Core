//! DHCPv4 pools that the tests of several modules share.

use super::*;
use std::sync::{Arc, Mutex};

pub(super) fn lease_sync_pool() -> Arc<Mutex<dhcp::LeasePool>> {
    pool_saving_to(None, None)
}

pub(super) fn pool_saving_to(
    lease_file: Option<std::path::PathBuf>,
    static_file: Option<std::path::PathBuf>,
) -> Arc<Mutex<dhcp::LeasePool>> {
    let dc = dhcp::DhcpConfig {
        server_ip: std::net::Ipv4Addr::new(192, 168, 1, 1),
        range_start: std::net::Ipv4Addr::new(192, 168, 1, 100),
        range_end: std::net::Ipv4Addr::new(192, 168, 1, 102),
        subnet_mask: std::net::Ipv4Addr::new(255, 255, 255, 0),
        router: std::net::Ipv4Addr::new(192, 168, 1, 1),
        dns: vec![std::net::Ipv4Addr::new(192, 168, 1, 1)],
        lease_secs: 3600,
        tftp_server: None,
        boot_file: None,
        domain_name: None,
        dnr: Vec::new(),
        lease_file,
        static_file,
    };
    Arc::new(Mutex::new(dhcp::LeasePool::new(&dc)))
}
