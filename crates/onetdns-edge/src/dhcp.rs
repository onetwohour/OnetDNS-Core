//! DHCPv4 server. The protocol has no authentication, so a request never binds an address that
//! another client owns or that this server did not hand out.

mod addresses;
mod departed;
mod ended;
mod holders;
/// Layer-2 delivery to DHCPv4 clients that have no address yet.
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
pub use holders::LeaseHolders;
pub use message::{valid_host_label, valid_hostname, ClientIdentity};
pub use names::{hostname_key, LeaseNameIndex, MAX_HOSTNAME};
pub(crate) use pool::OFFER_SECS;
pub use pool::{save_unlocked, Binding, Held, KeptReservations, LeasePool};
pub use socket::spawn_dhcp;
pub(crate) use socket::{recv_queued, LEASE_FILE_RETRY, MAX_REQUEST_BATCH};
pub use store::{ended_file, read_reservations, ReservationSave};

use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Clone)]
struct Lease {
    /// Hardware address last seen for this client.
    mac: [u8; 6],
    ip: u32,
    /// Uptime second the lease ends, so setting the wall clock neither ends nor stretches it.
    expiry: u64,
    hostname: Option<String>,
    /// Unix millisecond of the change that made this version, here or on a peer.
    changed: u64,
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
