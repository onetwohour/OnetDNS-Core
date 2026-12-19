//! Services for clients on the local network: DHCPv4 and DHCPv6 with their lease pools, IPv6 router
//! advertisements, TFTP for PXE boot, and the DNR options that point clients at the encrypted
//! resolver.

pub mod dhcp;
pub mod dhcp6;
pub mod dnr;
mod ordered_file;
pub mod ra;
mod state_line;
pub mod tftp;
