//! The lease file: its format, and reading and writing it.

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;

use onetdns_core::{from_hex, from_hex_array, push_hex, state_line, Clocks};

use super::pool::{split_key, Binding, Ia};
use crate::lease_log::complete_lines;
use crate::ordered_file::StagedWrite;

/// A file with another first line is not read. It changes only for a change a reader must not
/// skip; options come and go under the same header.
const LEASE_HEADER: &str = "ONETDNS-DHCP6-LEASES-V2\n";

/// `None` when there is nothing to restore. The file holds what the pool held when it was written,
/// so all of it is read.
fn read_persist_text(path: &std::path::Path) -> Option<String> {
    match onetdns_core::fs::read_regular_text(path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            onetdns_core::warn!(event = "dhcp6.restore_failed", path = %path.display(), %error, "Could not read saved DHCPv6 leases; not using them");
            None
        }
    }
}

pub(super) fn write_leases(save: &StagedWrite) {
    if let Err(e) = save.write() {
        onetdns_core::warn!(event = "dhcp6.lease_save_failed", path = ?save.path(), error = %e, "Could not save DHCPv6 leases to file");
    }
}

/// Of the live leases among `bindings`, which are by the key of their IA.
pub(super) fn lease_file_text(clocks: Clocks, bindings: &HashMap<Box<[u8]>, Binding>) -> String {
    let mut text = String::with_capacity(LEASE_HEADER.len() + bindings.len() * 80);
    text.push_str(LEASE_HEADER);
    let live = |binding: &Binding| binding.leased && binding.expiry > clocks.uptime;
    for (key, binding) in bindings.iter().filter(|(_, binding)| live(binding)) {
        push_lease_line(&mut text, clocks, key, binding);
    }
    text
}

/// The expiry goes out in wall-clock seconds, the clock that outlives a restart.
pub(super) fn push_lease_line(text: &mut String, clocks: Clocks, key: &[u8], binding: &Binding) {
    use std::fmt::Write;
    push_key(text, key);
    let expiry = clocks.wall_of(binding.expiry);
    let _ = writeln!(text, " {} {expiry}", Ipv6Addr::from(binding.ip));
}

/// The key alone: the IA holds no lease.
pub(super) fn push_removal_line(text: &mut String, key: &[u8]) {
    push_key(text, key);
    text.push('\n');
}

fn push_key(text: &mut String, key: &[u8]) {
    let (duid, iaid) = split_key(key);
    push_hex(text, duid);
    text.push(' ');
    push_hex(text, &iaid);
}

/// [`read_leases6`], empty when it reads nothing.
pub(super) fn load_leases6(path: &std::path::Path) -> HashMap<Box<[u8]>, Binding> {
    read_leases6(path).unwrap_or_default()
}

/// Replays the file: each line says what one IA holds now, a lease or, with its key alone, nothing.
/// One malformed line, or one giving an address another IA holds, discards the whole file: reading
/// half would lose track of which addresses are out and give one address to two clients. `None`
/// when the file is missing or discarded.
pub(super) fn read_leases6(path: &std::path::Path) -> Option<HashMap<Box<[u8]>, Binding>> {
    let mut out: HashMap<Box<[u8]>, Binding> = HashMap::new();
    let mut held = HashSet::new();
    let text = read_persist_text(path)?;
    let Some(text) = text.strip_prefix(LEASE_HEADER) else {
        onetdns_core::warn!(event = "dhcp6.leases_restore_invalid", path = %path.display(), "DHCPv6 lease file does not match the current format; not using it");
        return None;
    };
    let clocks = Clocks::now();
    let mut malformed = 0u64;
    for line in complete_lines(text) {
        let mut toks = line.split_whitespace();
        let ia = match (
            toks.next().and_then(from_hex),
            toks.next().and_then(from_hex_array::<4>),
        ) {
            (Some(duid), Some(iaid)) => Ia::new(&duid, iaid),
            _ => None,
        };
        let Some(ia) = ia else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        if let Some(old) = out.remove(ia.key()) {
            held.remove(&old.ip);
        }
        let Some(ip) = toks.next() else {
            continue;
        };
        let (Ok(ip), Some(Ok(expiry)), Some([])) = (
            ip.parse::<Ipv6Addr>(),
            toks.next().map(str::parse::<u64>),
            state_line::options(toks, []),
        ) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let ip = u128::from(ip);
        if !held.insert(ip) {
            malformed = malformed.saturating_add(1);
            continue;
        }
        let binding = Binding {
            ip,
            expiry: clocks.uptime_of(expiry),
            leased: true,
        };
        out.insert(ia.key().into(), binding);
    }
    if malformed > 0 {
        onetdns_core::warn!(
            event = "dhcp6.leases_restore_invalid",
            path = %path.display(),
            malformed,
            "DHCPv6 lease file is corrupted; not using it"
        );
        return None;
    }
    out.retain(|_, binding| binding.expiry > clocks.uptime);
    Some(out)
}

#[cfg(test)]
mod tests;
