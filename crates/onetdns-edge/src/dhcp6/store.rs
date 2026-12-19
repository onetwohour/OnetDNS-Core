//! The lease file: its format, and reading and writing it.

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;

use onetdns_core::{from_hex, from_hex_array, push_hex, Clocks};

use super::message::MAX_DUID_LEN;
use super::pool::{split_key, Binding, Ia, MAX_LEASES};
use crate::state_line;

/// A file with another first line is not read. It changes only for a change a reader must not
/// skip; options come and go under the same header.
const LEASE_HEADER: &str = "ONETDNS-DHCP6-LEASES-V1\n";
/// DUID, IAID, IP address and expiry, each with the byte after it.
const MAX_LINE: usize = (2 * MAX_DUID_LEN + 1) + 9 + 40 + 21;
/// A full lease file can be read back.
const MAX_PERSIST_FILE: u64 = (LEASE_HEADER.len() + MAX_LEASES * MAX_LINE) as u64;

/// `None` when there is nothing to restore.
fn read_persist_text(path: &std::path::Path) -> Option<String> {
    match onetdns_core::fs::read_text_limited(path, MAX_PERSIST_FILE) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            onetdns_core::warn!(event = "dhcp6.restore_failed", path = %path.display(), %error, "Could not read saved DHCPv6 leases; starting empty");
            None
        }
    }
}

/// Of leases by the key of their IA. Expiries go out in wall-clock seconds, the clock that outlives
/// a restart.
pub(super) fn lease_file_text<'a>(
    clocks: Clocks,
    leases: impl Iterator<Item = (&'a [u8], &'a Binding)>,
) -> String {
    use std::fmt::Write;
    let lines = leases.size_hint().1.unwrap_or(0);
    let mut text = String::with_capacity(LEASE_HEADER.len() + lines * 80);
    text.push_str(LEASE_HEADER);
    for (key, binding) in leases {
        let (duid, iaid) = split_key(key);
        push_hex(&mut text, duid);
        text.push(' ');
        push_hex(&mut text, &iaid);
        let expiry = clocks.wall_of(binding.expiry);
        let _ = writeln!(text, " {} {expiry}", Ipv6Addr::from(binding.ip));
    }
    text
}

/// One malformed line discards the whole file: reading half would lose track of which addresses are
/// out and give one address to two clients.
pub(super) fn load_leases6(path: &std::path::Path) -> HashMap<Box<[u8]>, Binding> {
    let mut out = HashMap::new();
    let mut seen_ips = HashSet::new();
    let Some(text) = read_persist_text(path) else {
        return out;
    };
    let Some(text) = text.strip_prefix(LEASE_HEADER) else {
        onetdns_core::warn!(event = "dhcp6.leases_restore_invalid", path = %path.display(), "DHCPv6 lease file does not match the current format; starting empty");
        return out;
    };
    let clocks = Clocks::now();
    let mut malformed = 0u64;
    for line in text.lines() {
        if out.len() >= MAX_LEASES {
            malformed = malformed.saturating_add(1);
            continue;
        }
        let mut toks = line.split_whitespace();
        let (Some(duid_s), Some(iaid_s), Some(ip_s), Some(exp_s)) =
            (toks.next(), toks.next(), toks.next(), toks.next())
        else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let (Some(duid), Some(iaid), Ok(ip), Ok(expiry)) = (
            from_hex(duid_s),
            from_hex_array::<4>(iaid_s),
            ip_s.parse::<Ipv6Addr>(),
            exp_s.parse::<u64>(),
        ) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let (Some(ia), Some([])) = (Ia::new(&duid, iaid), state_line::options(toks, [])) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let expiry = clocks.uptime_of(expiry);
        if expiry <= clocks.uptime {
            continue;
        }
        let ip = u128::from(ip);
        let binding = Binding {
            ip,
            expiry,
            leased: true,
        };
        if !seen_ips.insert(ip) || out.insert(ia.key().into(), binding).is_some() {
            malformed = malformed.saturating_add(1);
        }
    }
    if malformed > 0 {
        onetdns_core::warn!(
            event = "dhcp6.leases_restore_invalid",
            path = %path.display(),
            malformed,
            "DHCPv6 lease file is corrupted; starting empty"
        );
        return HashMap::new();
    }
    out
}

#[cfg(test)]
mod tests;
