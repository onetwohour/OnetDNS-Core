//! The lease and static assignment files: their formats, and reading and writing them.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use onetdns_core::{from_hex_array, push_hex, Clocks};

use super::message::{valid_hostname, ClientIdentity, MAX_IDENTITY_TEXT};
use super::names::MAX_HOSTNAME;
use super::{Lease, MAX_STATE_ENTRIES};
use crate::ordered_file::{OrderedFile, StagedWrite};
use crate::state_line;

/// A file that does not start with its header is not read. A header changes only for a change a
/// reader must not skip; options come and go under the same header.
const LEASE_HEADER: &str = "ONETDNS-DHCP4-LEASES-V2\n";
pub(super) const RESERVATION_HEADER: &str = "ONETDNS-DHCP4-RESERVATIONS-V2\n";
const HOSTNAME: &str = "hostname";

/// Identity, hardware address, IP address, expiry and the hostname option, each with the byte
/// after it.
const MAX_LINE: usize =
    (MAX_IDENTITY_TEXT + 1) + 13 + 16 + 21 + (HOSTNAME.len() + 1 + MAX_HOSTNAME + 1);
/// A full state file can be read back.
const MAX_PERSIST_FILE: u64 = (RESERVATION_HEADER.len() + MAX_STATE_ENTRIES * MAX_LINE) as u64;

/// `None` when there is nothing to restore.
fn read_persist_text(path: &std::path::Path) -> Option<String> {
    match onetdns_core::fs::read_text_limited(path, MAX_PERSIST_FILE) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            onetdns_core::warn!(event = "dhcp4.restore_failed", path = %path.display(), %error, "Could not read saved DHCP leases; starting empty");
            None
        }
    }
}

pub(super) fn write_leases(save: &StagedWrite) {
    if let Err(e) = save.write() {
        onetdns_core::warn!(event = "dhcp4.lease_save_failed", path = ?save.path(), error = %e, "Could not save DHCP leases to file");
    }
}

/// Expiries go out in wall-clock seconds, the clock that outlives a restart.
pub(super) fn lease_file_text(clocks: Clocks, leases: &HashMap<ClientIdentity, Lease>) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(LEASE_HEADER.len() + leases.len() * 64);
    text.push_str(LEASE_HEADER);
    for (identity, l) in leases.iter().filter(|(_, l)| l.expiry > clocks.uptime) {
        identity.push_text(&mut text);
        text.push(' ');
        push_hex(&mut text, &l.mac);
        let expiry = clocks.wall_of(l.expiry);
        let _ = write!(text, " {} {expiry}", Ipv4Addr::from(l.ip));
        push_hostname(&mut text, l.hostname.as_deref());
    }
    text
}

// Ends a line with its hostname option, if it has one.
fn push_hostname(text: &mut String, hostname: Option<&str>) {
    if let Some(hostname) = hostname {
        text.push(' ');
        text.push_str(HOSTNAME);
        text.push('=');
        text.push_str(hostname);
    }
    text.push('\n');
}

/// The hostname among the options after a line's fixed values; None when an option is malformed.
fn read_hostname<'a>(tokens: impl Iterator<Item = &'a str>) -> Option<Option<String>> {
    let [hostname] = state_line::options(tokens, [HOSTNAME])?;
    match hostname {
        Some(hostname) if !valid_hostname(hostname) => None,
        hostname => Some(hostname.map(str::to_string)),
    }
}

/// One line per assignment, by address, so saving does not reorder the file an operator edits.
pub(super) fn reservation_file_text<'a>(
    reservations: impl IntoIterator<Item = (&'a ClientIdentity, &'a (u32, Option<String>))>,
) -> String {
    let mut lines: Vec<_> = reservations.into_iter().collect();
    lines.sort_unstable_by_key(|(_, (ip, _))| *ip);
    let mut text = String::from(RESERVATION_HEADER);
    for (identity, (ip, h)) in lines {
        text.push_str(&format!("{} {}", identity.to_text(), Ipv4Addr::from(*ip)));
        push_hostname(&mut text, h.as_deref());
    }
    text
}

/// Static assignment file contents staged under the pool lock, to write once it is released.
#[must_use = "a change to the static assignments is not saved until this is written"]
pub struct ReservationSave(pub(super) Option<StagedWrite>);

impl ReservationSave {
    pub fn write(self) -> Result<(), String> {
        let Some(save) = self.0 else {
            return Ok(());
        };
        save.write().map_err(|error| {
            format!(
                "Could not save the DHCP static assignment file ({}): {error}",
                save.path().display()
            )
        })
    }

    /// `write` for a change no request waits on, so a failure is logged.
    pub fn write_or_warn(self) {
        if let Err(error) = self.write() {
            onetdns_core::warn!(event = "dhcp4.static_save_failed", %error, "Could not save DHCP static leases");
        }
    }
}

/// Fails on any malformed line instead of skipping it: operators edit this file, and saving an
/// empty table over it would erase their assignments. A missing file reads as empty.
pub fn read_reservations(
    path: &std::path::Path,
) -> Result<HashMap<ClientIdentity, (u32, Option<String>)>, String> {
    match read_reservation_bytes(path)? {
        Some(bytes) => parse_reservations(bytes, path),
        None => Ok(HashMap::new()),
    }
}

/// What people wrote to the static assignment file since this process last read or wrote it. A
/// missing file is no edit: the next save writes the assignments the pool holds back to it.
pub(super) fn read_edited_reservations(
    file: &OrderedFile,
) -> Result<Option<HashMap<ClientIdentity, (u32, Option<String>)>>, String> {
    let Some(mut held) = file.hold() else {
        return Ok(None);
    };
    let Some(bytes) = read_reservation_bytes(file.path())? else {
        return Ok(None);
    };
    let Some(edit) = held.edit(&bytes) else {
        return Ok(None);
    };
    let reservations = parse_reservations(bytes, file.path())?;
    held.note(edit);
    Ok(Some(reservations))
}

/// `None` when the file is missing.
fn read_reservation_bytes(path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    let shown = path.display();
    match onetdns_core::fs::read_bytes_limited(path, MAX_PERSIST_FILE) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => Err(format!(
            "DHCP static assignment file exceeds the {} MiB limit ({shown})",
            MAX_PERSIST_FILE / (1024 * 1024)
        )),
        Err(error) => Err(format!(
            "Could not read the DHCP static assignment file ({shown}): {error}"
        )),
    }
}

fn parse_reservations(
    bytes: Vec<u8>,
    path: &std::path::Path,
) -> Result<HashMap<ClientIdentity, (u32, Option<String>)>, String> {
    let shown = path.display();
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("DHCP static assignment file is not UTF-8 text ({shown})"))?;
    let body = text.strip_prefix(RESERVATION_HEADER).ok_or_else(|| {
        format!(
            "The first line of the DHCP static assignment file ({shown}) must be {}",
            RESERVATION_HEADER.trim_end()
        )
    })?;
    let mut out = HashMap::new();
    for (index, line) in body.lines().enumerate() {
        let line_no = index + 2;
        if out.len() >= MAX_STATE_ENTRIES {
            return Err(format!(
                "DHCP static assignment file ({shown}) has more than {MAX_STATE_ENTRIES} entries"
            ));
        }
        let bad =
            || format!("Line {line_no} of the DHCP static assignment file ({shown}) is malformed");
        let mut toks = line.split_whitespace();
        let (Some(identity_s), Some(ip_s)) = (toks.next(), toks.next()) else {
            return Err(bad());
        };
        let (Some(identity), Ok(ip), Some(hostname)) = (
            ClientIdentity::from_text(identity_s),
            ip_s.parse::<Ipv4Addr>(),
            read_hostname(toks),
        ) else {
            return Err(bad());
        };
        if out.insert(identity, (u32::from(ip), hostname)).is_some() {
            return Err(format!(
                "Line {line_no} of the DHCP static assignment file ({shown}) repeats a client listed earlier"
            ));
        }
    }
    Ok(out)
}

/// Drops the whole file on any malformed line: a partial read loses which addresses are out,
/// and the same address goes to two clients.
pub(super) fn load_leases(path: &std::path::Path) -> HashMap<ClientIdentity, Lease> {
    let mut out = HashMap::new();
    let mut seen_ips = std::collections::HashSet::new();
    let Some(text) = read_persist_text(path) else {
        return out;
    };
    let Some(text) = text.strip_prefix(LEASE_HEADER) else {
        onetdns_core::warn!(event = "dhcp4.leases_restore_invalid", path = %path.display(), "DHCP lease file does not match the current format; starting empty");
        return out;
    };
    let clocks = Clocks::now();
    let mut malformed = 0u64;
    for line in text.lines() {
        if out.len() >= MAX_STATE_ENTRIES {
            malformed = malformed.saturating_add(1);
            continue;
        }
        let mut toks = line.split_whitespace();
        let (Some(identity_s), Some(mac_s), Some(ip_s), Some(exp_s)) =
            (toks.next(), toks.next(), toks.next(), toks.next())
        else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let (Some(identity), Some(mac), Ok(ip), Ok(expiry), Some(hostname)) = (
            ClientIdentity::from_text(identity_s),
            from_hex_array(mac_s),
            ip_s.parse::<Ipv4Addr>(),
            exp_s.parse::<u64>(),
            read_hostname(toks),
        ) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let expiry = clocks.uptime_of(expiry);
        if expiry <= clocks.uptime {
            continue;
        }
        let ip = u32::from(ip);
        if identity
            .hardware()
            .is_some_and(|identity_mac| identity_mac != mac)
            || out.contains_key(&identity)
            || !seen_ips.insert(ip)
        {
            malformed = malformed.saturating_add(1);
            continue;
        }
        out.insert(
            identity,
            Lease {
                mac,
                ip,
                expiry,
                hostname,
            },
        );
    }
    if malformed > 0 {
        onetdns_core::warn!(
            event = "dhcp4.leases_restore_invalid",
            path = %path.display(),
            malformed,
            "DHCP lease file is corrupted; starting empty"
        );
        return HashMap::new();
    }
    out
}

#[cfg(test)]
mod tests;
