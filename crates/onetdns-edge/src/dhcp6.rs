//! DHCPv6 server that hands out addresses and announces this server as DNS. Leases persist to a
//! file, so a client keeps its address across restarts.
//!
//! The protocol has no authentication, so limits are the whole defense: without caps on client ID
//! length and lease count, made-up IDs could exhaust every address and all memory.

mod message;
mod pool;
mod reply;
mod socket;
mod store;
#[cfg(test)]
#[path = "../tests/unit/dhcp6/testing.rs"]
mod testing;

pub use message::{make_server_duid, valid_duid, MAX_DUID_LEN};
pub use pool::{save_unlocked, Lease6Pool};
pub use socket::spawn_dhcp6;

use std::net::Ipv6Addr;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Dhcp6Config {
    pub server_duid: Vec<u8>,
    pub range_start: Ipv6Addr,
    pub range_end: Ipv6Addr,
    pub dns: Vec<Ipv6Addr>,
    /// OPTION_V6_DNR values, in priority order.
    pub dnr: Vec<Vec<u8>>,
    /// Interface that joins the multicast group; 0 for the OS default.
    pub interface_index: u32,
    pub lease_secs: u32,

    pub lease_file: Option<PathBuf>,
}
