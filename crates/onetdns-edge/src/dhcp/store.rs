//! The lease, ended lease and static assignment files: their formats, and reading and writing them.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use onetdns_core::{from_hex_array, push_hex, state_line, Clocks};

use super::ended::End;
use super::message::{valid_host_label, valid_hostname, ClientIdentity};
use super::Lease;
use crate::lease_log::{corrupted, read_complete, LeaseLog};
use crate::ordered_file::{OrderedFile, StagedWrite};

/// A file that does not start with its header is not read. A header changes only for a change a
/// reader must not skip; options come and go under the same header.
const LEASE_HEADER: &str = "ONETDNS-DHCP4-LEASES-V3\n";
pub(super) const RESERVATION_HEADER: &str = "ONETDNS-DHCP4-RESERVATIONS-V2\n";
/// A file of its own, which releases before it do not read: a line they cannot skip in the lease
/// file would make them refuse it.
const ENDED_HEADER: &str = "ONETDNS-DHCP4-ENDED-V1\n";
const HOSTNAME: &str = "hostname";
/// [`Lease::changed`](super::Lease); a lease saved without it orders by its expiry.
const CHANGED: &str = "changed";

pub(super) fn write_leases(save: &StagedWrite) -> bool {
    let result = save.write();
    if let Err(e) = &result {
        onetdns_core::warn!(event = "dhcp4.lease_save_failed", path = ?save.path(), error = %e, "Could not save DHCP leases to file");
    }
    result.is_ok()
}

pub(super) fn lease_file_text(clocks: Clocks, leases: &HashMap<ClientIdentity, Lease>) -> String {
    let mut text = String::with_capacity(LEASE_HEADER.len() + leases.len() * 64);
    text.push_str(LEASE_HEADER);
    for (identity, lease) in leases.iter().filter(|(_, l)| l.expiry > clocks.uptime) {
        push_lease_line(&mut text, clocks, identity, lease);
    }
    text
}

/// The expiry goes out in wall-clock seconds, the clock that outlives a restart.
pub(super) fn push_lease_line(
    text: &mut String,
    clocks: Clocks,
    identity: &ClientIdentity,
    lease: &Lease,
) {
    use std::fmt::Write;
    identity.push_text(text);
    text.push(' ');
    push_hex(text, &lease.mac);
    let expiry = clocks.wall_of(lease.expiry);
    let _ = write!(text, " {} {expiry}", Ipv4Addr::from(lease.ip));
    if lease.changed != 0 {
        let _ = write!(text, " {CHANGED}={}", lease.changed);
    }
    push_hostname(text, lease.hostname.as_deref());
}

/// The identity alone: the client holds no lease, or in the ended lease file, no record.
pub(super) fn push_removal_line(text: &mut String, identity: &ClientIdentity) {
    identity.push_text(text);
    text.push('\n');
}

/// Where the records of leases that ended early are saved for `lease_file`.
pub fn ended_file(lease_file: &Path) -> PathBuf {
    let mut name = lease_file.as_os_str().to_owned();
    name.push(".ended");
    name.into()
}

/// A failure leaves the records to the file as it was: they keep peers' copies out, and the lease
/// file still holds every lease.
pub(super) fn write_ended(save: &StagedWrite) {
    if let Err(error) = save.write() {
        onetdns_core::warn!(event = "dhcp4.ended_save_failed", path = ?save.path(), %error, "Could not save the records of DHCP leases that ended early");
    }
}

pub(super) fn ended_file_text(clocks: Clocks, records: &HashMap<ClientIdentity, End>) -> String {
    let mut text = String::with_capacity(ENDED_HEADER.len() + records.len() * 48);
    text.push_str(ENDED_HEADER);
    for (identity, end) in records.iter().filter(|(_, end)| end.until > clocks.uptime) {
        push_end_line(&mut text, clocks, identity, *end);
    }
    text
}

/// `identity changed until`, with the time the lease would have ended in wall-clock seconds.
pub(super) fn push_end_line(
    text: &mut String,
    clocks: Clocks,
    identity: &ClientIdentity,
    end: End,
) {
    use std::fmt::Write;
    identity.push_text(text);
    let _ = writeln!(text, " {} {}", end.changed, clocks.wall_of(end.until));
}

/// Replays the ended lease file as [`read_leases`] does the lease file, and drops the records that
/// lapsed. Fails on a malformed line. `None` when the file is missing.
pub(super) fn read_ended(path: &Path) -> std::io::Result<Option<HashMap<ClientIdentity, End>>> {
    let Some(bytes) = read_complete(path)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes).unwrap_or_default();
    let Some(text) = text.strip_prefix(ENDED_HEADER) else {
        return Err(corrupted("the file does not match the current format"));
    };
    let clocks = Clocks::now();
    let mut out = HashMap::new();
    for (index, line) in text.lines().enumerate() {
        let malformed = || corrupted(format!("line {} is malformed", index + 2));
        let mut toks = line.split_whitespace();
        let identity = toks
            .next()
            .and_then(ClientIdentity::from_text)
            .ok_or_else(malformed)?;
        let Some(changed) = toks.next() else {
            out.remove(&identity);
            continue;
        };
        let (Ok(changed), Some(Ok(until)), Some([])) = (
            changed.parse::<u64>(),
            toks.next().map(str::parse::<u64>),
            state_line::options(toks, []),
        ) else {
            return Err(malformed());
        };
        let until = clocks.uptime_of(until);
        out.insert(identity, End { changed, until });
    }
    out.retain(|_, end| end.until > clocks.uptime);
    Ok(Some(out))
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
    hostname_of(hostname)
}

fn hostname_of(option: Option<&str>) -> Option<Option<String>> {
    match option {
        Some(hostname) if !valid_hostname(hostname) => None,
        hostname => Some(hostname.map(str::to_string)),
    }
}

/// The hostname and change of a lease line; None when an option is malformed.
fn read_lease_options<'a>(tokens: impl Iterator<Item = &'a str>) -> Option<(Option<String>, u64)> {
    let [hostname, changed] = state_line::options(tokens, [HOSTNAME, CHANGED])?;
    let changed = match changed {
        Some(changed) => changed.parse().ok()?,
        None => 0,
    };
    Some((hostname_of(hostname)?, changed))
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

/// Static assignment file contents staged under the pool lock.
#[must_use = "a change to the static assignments is not saved until this is written"]
pub struct ReservationSave {
    pub(super) write: Option<StagedWrite>,
    /// What the change replaced, for [`LeasePool::write_or_undo`](super::LeasePool::write_or_undo).
    pub(super) undo: Option<Assignments>,
}

/// One client's static assignments before a change.
pub(super) struct Assignments {
    pub(super) identity: ClientIdentity,
    pub(super) applied: Option<(u32, Option<String>)>,
    pub(super) set_aside: Option<(u32, Option<String>)>,
}

impl ReservationSave {
    pub fn write(self) -> Result<(), String> {
        let Some(save) = self.write else {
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
    match onetdns_core::fs::read_regular(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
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
        if hostname
            .as_deref()
            .is_some_and(|name| !valid_host_label(name))
        {
            return Err(bad());
        }
        if out.insert(identity, (u32::from(ip), hostname)).is_some() {
            return Err(format!(
                "Line {line_no} of the DHCP static assignment file ({shown}) repeats a client listed earlier"
            ));
        }
    }
    Ok(out)
}

/// [`read_leases`] and the log that writes them. A file it cannot read is left as it is until it
/// can be read, and no client is answered meanwhile: the leases in it may be in use.
pub(super) fn load_leases(path: PathBuf) -> (HashMap<ClientIdentity, Lease>, LeaseLog) {
    match read_leases(&path) {
        Ok(leases) => (leases.unwrap_or_default(), LeaseLog::new(path)),
        Err(error) => {
            onetdns_core::warn!(event = "dhcp4.restore_failed", path = %path.display(), %error, "Could not read saved DHCP leases; answering no client until the file can be read");
            (HashMap::new(), LeaseLog::unread_file(path))
        }
    }
}

/// Replays the file: each line says what one client holds now, a lease or, with the identity
/// alone, nothing. Fails on a malformed line, or on a line giving an address another client holds:
/// a partial read loses which addresses are out, and the same address goes to two clients. `None`
/// when the file is missing.
pub(super) fn read_leases(
    path: &std::path::Path,
) -> std::io::Result<Option<HashMap<ClientIdentity, Lease>>> {
    let mut out: HashMap<ClientIdentity, Lease> = HashMap::new();
    let mut held = std::collections::HashSet::new();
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
        let Some(identity) = toks.next().and_then(ClientIdentity::from_text) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        if let Some(old) = out.remove(&identity) {
            held.remove(&old.ip);
        }
        let Some(mac) = toks.next() else {
            continue;
        };
        let (Some(mac), Some(Ok(ip)), Some(Ok(expiry)), Some((hostname, changed))) = (
            from_hex_array(mac),
            toks.next().map(str::parse::<Ipv4Addr>),
            toks.next().map(str::parse::<u64>),
            read_lease_options(toks),
        ) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let ip = u32::from(ip);
        if identity
            .hardware()
            .is_some_and(|identity_mac| identity_mac != mac)
            || !held.insert(ip)
        {
            malformed = malformed.saturating_add(1);
            continue;
        }
        let expiry = clocks.uptime_of(expiry);
        out.insert(
            identity,
            Lease {
                mac,
                ip,
                expiry,
                hostname,
                changed,
            },
        );
    }
    if malformed > 0 {
        return Err(corrupted(format!(
            "lines that are malformed or give an address another client holds: {malformed}"
        )));
    }
    out.retain(|_, lease| lease.expiry > clocks.uptime);
    Ok(Some(out))
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp/store.rs"]
mod tests;
