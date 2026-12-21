//! DHCP keys, with router advertisements and TFTP.

use super::formats::valid_dns_name;
use super::invalid;
use super::load::ConfigError;
use crate::keys::Config;

/// Neighbor discovery is never fragmented (RFC 6980): the IPv6 minimum MTU less the IPv6 and RA
/// headers, the link-layer address, MTU and prefix options and the RDNSS header, at 16 bytes each.
const MAX_RA_DNS: usize = (1280 - 40 - 16 - 8 - 8 - 32 - 8) / 16;

impl Config {
    /// Checked even with the service off, so turning it on cannot keep the server from starting.
    /// Subnet and range checks that combine values are left to service startup.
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
            if server.parse::<std::net::Ipv4Addr>().is_err() {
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
mod tests {
    use super::*;

    #[test]
    fn dhcp6_interface_index_is_bounded_and_visible() {
        let config = Config::from_toml_str("dhcp6_interface_index = 17\n").unwrap();
        assert_eq!(config.dhcp6_interface_index, 17);
        assert!(config
            .effective_json()
            .contains("\"dhcp6_interface_index\":17"));
        assert!(Config::from_toml_str("dhcp6_interface_index = 4294967296\n").is_err());
    }

    #[test]
    fn dhcp_lease_lifetime_must_fit_the_wire() {
        assert!(Config::from_toml_str("dhcp_lease_secs = 0\n").is_err());
        assert!(Config::from_toml_str("dhcp_lease_secs = 4294967296\n").is_err());
        assert_eq!(
            Config::from_toml_str("dhcp_lease_secs = 4294967295\n")
                .unwrap()
                .dhcp_lease_secs,
            u64::from(u32::MAX)
        );
    }

    #[test]
    /// Such values would be stored and then fail at service start, or, for router advertisements,
    /// turn off without a warning.
    fn unsendable_edge_service_values_are_rejected() {
        for text in [
            "dhcp_local_domain = \"bad domain\"\n",
            "dhcp_tftp_server = \"bogus\"\n",
            "dhcp_tftp_server = \"fd00::1\"\n",
            "dhcp6_dns = [\"10.0.0.1\"]\n",
            "ra_prefix = \"fd31:e5e5::\"\n",
            "ra_prefix = \"fd31:e5e5::/129\"\n",
            "ra_prefix = \"fd31:e5e5::1/64\"\n",
            "ra_prefix = \"10.0.0.0/8\"\n",
            "ra_interval = 0\n",
            "ra_interval = 100000\n",
            "ra_router_lifetime = 65535\n",
            "ra_interval = 600\nra_router_lifetime = 300\n",
            "ra_mtu = 100\n",
            "ra_dns = [\"10.0.0.53\"]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        let long = format!("dhcp_boot_file = \"{}\"\n", "b".repeat(256));
        assert!(Config::from_toml_str(&long).is_err());
        Config::from_toml_str(
            "dhcp_local_domain = \"home.arpa\"\ndhcp_tftp_server = \"10.0.0.2\"\ndhcp6_dns = [\"fd00::53\"]\nra_prefix = \"fd31:e5e5::/64\"\nra_interval = 30\nra_router_lifetime = 0\nra_mtu = 1500\nra_dns = [\"fd00::53\"]\n",
        )
        .expect("쓸 수 있는 값은 받아들인다");
    }

    #[test]
    /// More would not fit an unfragmented advertisement beside the other options.
    fn ra_dns_holds_what_fits_in_one_advertisement() {
        let servers = |count: usize| {
            let list: Vec<String> = (1..=count).map(|i| format!("\"fd00::{i:x}\"")).collect();
            format!("ra_dns = [{}]\n", list.join(", "))
        };
        assert_eq!(
            Config::from_toml_str(&servers(MAX_RA_DNS))
                .unwrap()
                .ra_dns
                .len(),
            73
        );
        let error = Config::from_toml_str(&servers(MAX_RA_DNS + 1)).unwrap_err();
        assert!(error.to_string().contains("at most 73"), "{error}");
    }

    #[test]
    fn tftp_off_loopback_needs_a_read_allow_list() {
        let base = "tftp_enable = true
tftp_root = \"/srv/tftp\"
";
        let error = Config::from_toml_str(&format!(
            "{base}tftp_listen = \"0.0.0.0:69\"
"
        ))
        .expect_err("TFTP on a network address without tftp_read_allow was accepted");
        assert!(error.to_string().contains("tftp_read_allow"), "{error}");
        let cfg = Config::from_toml_str(&format!(
            "{base}tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/24\"]
"
        ))
        .unwrap();
        assert_eq!(cfg.tftp_read_allow.len(), 1);
        Config::from_toml_str(&format!(
            "{base}tftp_listen = \"127.0.0.1:69\"
"
        ))
        .unwrap();
        Config::from_toml_str(
            "tftp_listen = \"0.0.0.0:69\"
",
        )
        .unwrap();
        assert!(Config::from_toml_str(
            "tftp_read_allow = [\"bogus\"]
"
        )
        .is_err());
    }

    #[test]
    fn tftp_writes_off_loopback_without_allow_list_are_advised() {
        let cfg = Config::from_toml_str(
            "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/16\"]
tftp_writable = true
",
        )
        .unwrap();
        assert!(
            cfg.advisories()
                .iter()
                .any(|line| line.contains("tftp_write_allow")),
            "writable TFTP off loopback without tftp_write_allow was not advised"
        );
        let cfg = Config::from_toml_str(
            "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/16\"]
tftp_writable = true
tftp_write_allow = [\"192.168.0.0/16\"]
",
        )
        .unwrap();
        assert!(!cfg
            .advisories()
            .iter()
            .any(|line| line.contains("tftp_write_allow")));
        Config::from_toml_str(
            "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"127.0.0.1:69\"
tftp_writable = true
",
        )
        .unwrap();
    }
}
