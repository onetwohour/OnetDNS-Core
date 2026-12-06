//! DHCPv4 server. The protocol has no authentication, so a request never binds an address that
//! another client owns or that this server did not hand out.

mod addresses;
mod message;
mod names;
mod pool;
mod reply;
mod socket;
mod store;
#[cfg(test)]
mod testing;

pub(crate) use addresses::FreeAddresses;
pub use message::{valid_hostname, ClientIdentity};
pub(crate) use names::hostname_key;
pub use names::LeaseNameIndex;
pub use pool::{save_unlocked, LeasePool};
pub use socket::spawn_dhcp;
pub(crate) use socket::MAX_REQUEST_BATCH;
pub use store::read_reservations;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// Cap on entries held in memory and in the state files.
const MAX_STATE_ENTRIES: usize = 100_000;

/// Shrinks a map left sparse by mass expiry or release.
fn shrink_map_if_sparse<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    let len = map.len();
    if len == 0 {
        *map = HashMap::new();
    } else if map.capacity() > len.saturating_mul(4).max(16) {
        map.shrink_to(len.saturating_mul(2));
    }
}

#[derive(Clone)]
struct Lease {
    /// Hardware address last seen for this client.
    mac: [u8; 6],
    ip: u32,
    expiry: u64,
    hostname: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DhcpConfig {
    /// Sent as the server identifier.
    pub server_ip: Ipv4Addr,
    pub range_start: Ipv4Addr,
    pub range_end: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub router: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
    pub lease_secs: u32,

    pub tftp_server: Option<Ipv4Addr>,

    pub boot_file: Option<String>,

    pub domain_name: Option<String>,

    /// DNR Instance Data for option 162, in priority order.
    pub dnr: Vec<Vec<u8>>,

    pub lease_file: Option<PathBuf>,

    /// Where static assignments are saved.
    pub static_file: Option<PathBuf>,
}
