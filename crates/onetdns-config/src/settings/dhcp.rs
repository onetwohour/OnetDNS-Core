use std::net::Ipv4Addr;

use super::invalid;
use crate::error::ConfigError;
use crate::formats::valid_dns_name;
use crate::keys::Config;

/// RFC 6980 forbids fragments: the minimum MTU less the headers and the other options.
const MAX_RA_DNS: usize = (1280 - 40 - 16 - 8 - 8 - 32 - 8) / 16;

impl Config {
    pub fn dhcp_subnet(&self) -> Result<(Ipv4Addr, Ipv4Addr), String> {
        let server = self.dhcp_server_ip.as_deref();
        let server = server.ok_or("dhcp_server_ip is required")?;
        let server = server.parse().map_err(|_| "dhcp_server_ip is malformed")?;
        let mask = self.dhcp_subnet_mask.as_deref().unwrap_or("255.255.255.0");
        let mask: Ipv4Addr = mask.parse().map_err(|_| "dhcp_subnet_mask is malformed")?;
        let bits = u32::from(mask);
        if bits == 0 || bits.leading_ones() + bits.trailing_zeros() != u32::BITS {
            return Err("dhcp_subnet_mask must be a valid netmask with contiguous bits".into());
        }
        Ok((server, mask))
    }

    /// Checked with the service off too, so turning it on cannot stop the server.
    pub(super) fn check_dhcp(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if !(1..=u64::from(u32::MAX)).contains(&self.dhcp_lease_secs) {
            return Err(ConfigError::Invalid(
                "`dhcp_lease_secs` must be within 1..=4294967295 seconds, the range the DHCP wire format can carry"
                    .into(),
            ));
        }
        if !self.dhcp_local_domain.is_empty() && !valid_dns_name(&self.dhcp_local_domain) {
            return invalid(format!(
                "dhcp_local_domain needs a valid DNS name: {}",
                self.dhcp_local_domain
            ));
        }
        if let Some(server) = &self.dhcp_tftp_server {
            if server.parse::<Ipv4Addr>().is_err() {
                return invalid(format!("dhcp_tftp_server needs an IPv4 address: {server}"));
            }
        }
        if let Some(file) = &self.dhcp_boot_file {
            if file.is_empty() || file.len() > 255 || file.bytes().any(|b| b == 0) {
                return invalid(
                    "dhcp_boot_file must be a 1 to 255 byte name that fits in one DHCP option"
                        .into(),
                );
            }
        }
        for server in &self.dhcp6_dns {
            if server.parse::<std::net::Ipv6Addr>().is_err() {
                return invalid(format!(
                    "dhcp6_dns entries must be IPv6 addresses: {server}"
                ));
            }
        }
        for server in &self.ra_dns {
            if server.parse::<std::net::Ipv6Addr>().is_err() {
                return invalid(format!("ra_dns entries must be IPv6 addresses: {server}"));
            }
        }
        if self.ra_dns.len() > MAX_RA_DNS {
            return invalid(format!(
                "ra_dns holds at most {MAX_RA_DNS} addresses, as many as fit in a 1280-byte router advertisement"
            ));
        }
        if let Some(prefix) = &self.ra_prefix {
            let parsed = prefix.split_once('/').and_then(|(address, length)| {
                let address = address.trim().parse::<std::net::Ipv6Addr>().ok()?;
                let length = length.trim().parse::<u8>().ok().filter(|l| *l <= 128)?;
                Some((address, length))
            });
            let Some((address, length)) = parsed else {
                return invalid(format!(
                    "ra_prefix needs an IPv6 address and prefix length, such as fd00:1::/64: {prefix}"
                ));
            };
            let host_bits = u128::from(address)
                .checked_shl(u32::from(length))
                .unwrap_or(0);
            if address.is_unspecified() || host_bits != 0 {
                return invalid(format!(
                    "ra_prefix must be a network address with every bit after the prefix length set to 0: {prefix}"
                ));
            }
        }
        if !(4..=1_800).contains(&self.ra_interval) {
            return invalid(
                "ra_interval must be within the RFC 4861 router advertisement range of 4 to 1800 seconds".into(),
            );
        }
        let lifetime = u64::from(self.ra_router_lifetime);
        if lifetime != 0 && !(self.ra_interval..=9_000).contains(&lifetime) {
            return invalid(
                "ra_router_lifetime must be 0, or at least ra_interval and at most 9000 seconds; if it is shorter than the advertisement interval, the default route disappears before the next advertisement"
                    .into(),
            );
        }
        if self.ra_mtu != 0 && self.ra_mtu < 1_280 {
            return invalid("ra_mtu must be 0 or at least 1280, the IPv6 minimum MTU".into());
        }
        if self.tftp_enable
            && !self.tftp_listen.ip().is_loopback()
            && self.tftp_read_allow.is_empty()
        {
            return Err(ConfigError::Invalid(format!(
                "TFTP on {} answers anyone who can send it a packet; set the client CIDRs allowed to read boot files in tftp_read_allow",
                self.tftp_listen
            )));
        }
        if self.tftp_enable
            && self.tftp_writable
            && !self.tftp_listen.ip().is_loopback()
            && self.tftp_write_allow.is_empty()
        {
            soft.push("To allow TFTP writes from outside addresses, set the allowed source CIDRs in tftp_write_allow".into(),);
        }

        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/settings/dhcp.rs"]
mod tests;
