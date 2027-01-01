mod addresses;
mod departed;
mod ended;
mod holders;
mod l2;
mod message;
mod names;
mod pool;
mod reply;
mod socket;
mod store;
#[cfg(test)]
#[path = "../tests/unit/dhcp/testing.rs"]
mod testing;

pub(crate) use addresses::FreeAddresses;
pub use ended::ended_file;
pub use holders::LeaseHolders;
pub(crate) use l2::recv_queued;
pub use message::{valid_host_label, valid_hostname, ClientIdentity};
pub use names::{hostname_key, LeaseNameIndex, MAX_HOSTNAME};
pub(crate) use pool::OFFER_SECS;
pub use pool::{save_unlocked, Binding, Held, KeptReservations, LeasePool};
pub use socket::spawn_dhcp;
pub(crate) use socket::{LEASE_FILE_RETRY, MAX_REQUEST_BATCH};
pub use store::{read_reservations, ReservationSave};

use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Clone)]
struct Lease {
    mac: [u8; 6],
    ip: u32,
    /// Uptime second, so setting the wall clock neither ends nor stretches a lease.
    expiry: u64,
    hostname: Option<String>,
    /// Unix millisecond.
    changed: u64,
}

#[derive(Debug, Clone)]
pub struct DhcpConfig {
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

    pub dnr: Vec<Vec<u8>>,

    pub lease_file: Option<PathBuf>,

    pub static_file: Option<PathBuf>,
}
