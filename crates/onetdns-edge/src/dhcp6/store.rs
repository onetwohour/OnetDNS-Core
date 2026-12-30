//! The lease file: its format, and reading and writing it.

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::path::PathBuf;

use onetdns_core::{from_hex, from_hex_array, push_hex, state_line, Clocks};

use super::pool::{split_key, Binding, Ia};
use crate::lease_log::{corrupted, read_complete, LeaseLog};
use crate::ordered_file::StagedWrite;

/// A file with another first line is not read. It changes only for a change a reader must not
/// skip; options come and go under the same header.
const LEASE_HEADER: &str = "ONETDNS-DHCP6-LEASES-V2\n";

pub(super) fn write_leases(save: &StagedWrite) -> bool {
    let result = save.write();
    if let Err(e) = &result {
        onetdns_core::warn!(event = "dhcp6.lease_save_failed", path = ?save.path(), error = %e, "Could not save DHCPv6 leases to file");
    }
    result.is_ok()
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

/// [`read_leases6`] and the log that writes them; like
/// [`dhcp::store::load_leases`](crate::dhcp::store::load_leases), it answers no client until the
/// file can be read.
pub(super) fn load_leases6(path: PathBuf) -> (HashMap<Box<[u8]>, Binding>, LeaseLog) {
    match read_leases6(&path) {
        Ok(bindings) => (bindings.unwrap_or_default(), LeaseLog::new(path)),
        Err(error) => {
            onetdns_core::warn!(event = "dhcp6.restore_failed", path = %path.display(), %error, "Could not read saved DHCPv6 leases; answering no client until the file can be read");
            (HashMap::new(), LeaseLog::unread_file(path))
        }
    }
}

/// Replays the file: each line says what one IA holds now, a lease or, with its key alone, nothing.
/// Fails on a malformed line, or on one giving an address another IA holds: reading half would
/// lose track of which addresses are out and give one address to two clients. `None` when the file
/// is missing.
pub(super) fn read_leases6(
    path: &std::path::Path,
) -> std::io::Result<Option<HashMap<Box<[u8]>, Binding>>> {
    let mut out: HashMap<Box<[u8]>, Binding> = HashMap::new();
    let mut held = HashSet::new();
    let Some(bytes) = read_complete(path)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes).unwrap_or_default();
    let Some(text) = text.strip_prefix(LEASE_HEADER) else {
        return Err(corrupted("the file does not match the current format"));
    };
    let clocks = Clocks::now();
    let mut malformed = 0u64;
    for line in text.lines() {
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
        return Err(corrupted(format!(
            "lines that are malformed or give an address another IA holds: {malformed}"
        )));
    }
    out.retain(|_, binding| binding.expiry > clocks.uptime);
    Ok(Some(out))
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp6/store.rs"]
mod tests;
