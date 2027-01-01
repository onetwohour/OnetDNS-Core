//! A peer may still hold a copy of the lease, which this record outranks.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use onetdns_core::{shrink_if_sparse, state_line, Clocks};

use super::message::ClientIdentity;
use super::store::push_removal_line;
use super::Lease;
use crate::lease_log::{corrupted, read_complete, LeaseLog};
use crate::ordered_file::StagedWrite;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct End {
    /// Unix millisecond.
    pub(super) changed: u64,
    /// Uptime second the lease would have ended; no copy outlives it.
    pub(super) until: u64,
}

#[derive(Default)]
pub(super) struct Ended {
    by_identity: HashMap<ClientIdentity, End>,
    order: BTreeSet<(u64, ClientIdentity)>,
    log: Option<LeaseLog>,
}

impl Ended {
    /// An unreadable file only loses records: the lease file says which addresses are out.
    pub(super) fn load(path: Option<PathBuf>) -> Self {
        let mut ended = Self::default();
        if let Some(path) = path {
            ended.read(&path);
            ended.log = Some(LeaseLog::new(path));
        }
        ended
    }

    fn read(&mut self, path: &std::path::Path) {
        match read_ended(path) {
            Ok(Some(records)) => {
                self.by_identity.clear();
                self.order.clear();
                for (identity, end) in records {
                    self.link(identity, end);
                }
            }
            Ok(None) => {}
            Err(error) => {
                onetdns_core::warn!(event = "dhcp4.ended_restore_failed", path = %path.display(), %error, "Could not read the records of DHCP leases that ended early; peers may bring those leases back");
            }
        }
    }

    pub(super) fn move_to(&mut self, path: Option<PathBuf>) {
        self.log = path.map(LeaseLog::new);
    }

    pub(super) fn lend(&mut self) {
        if let Some(log) = &mut self.log {
            log.lend();
        }
    }

    pub(super) fn take_back(&mut self) {
        let Some(log) = self.log.as_mut().filter(|log| log.lent()) else {
            return;
        };
        log.take_back();
        let path = log.path().to_path_buf();
        self.read(&path);
    }

    pub(super) fn stage(&mut self) -> Option<StagedWrite> {
        let records = &self.by_identity;
        self.log
            .as_mut()?
            .stage(records.len(), |clocks| ended_file_text(clocks, records))
    }

    /// A stop between the two writes of a save leaves a lease beside the record of its end.
    pub(super) fn settle(
        &mut self,
        leases: &HashMap<ClientIdentity, Lease>,
    ) -> Vec<ClientIdentity> {
        let mut ending = Vec::new();
        let mut outranked = Vec::new();
        for (identity, end) in &self.by_identity {
            match leases.get(identity) {
                Some(lease) if lease.changed != 0 && lease.changed < end.changed => {
                    ending.push(identity.clone());
                }
                Some(_) => outranked.push(identity.clone()),
                None => {}
            }
        }
        for identity in &outranked {
            self.forget(identity);
        }
        ending
    }

    pub(super) fn get(&self, identity: &ClientIdentity) -> Option<End> {
        self.by_identity.get(identity).copied()
    }

    pub(super) fn note(&mut self, identity: ClientIdentity, end: End) {
        self.unlink(&identity);
        if let Some(log) = &mut self.log {
            log.note(|text, clocks| push_end_line(text, clocks, &identity, end));
        }
        self.link(identity, end);
    }

    pub(super) fn forget(&mut self, identity: &ClientIdentity) {
        if self.unlink(identity).is_some() {
            self.log_removal(identity);
        }
    }

    fn link(&mut self, identity: ClientIdentity, end: End) {
        self.order.insert((end.until, identity.clone()));
        self.by_identity.insert(identity, end);
    }

    fn unlink(&mut self, identity: &ClientIdentity) -> Option<End> {
        let end = self.by_identity.remove(identity)?;
        self.order.remove(&(end.until, identity.clone()));
        Some(end)
    }

    fn log_removal(&mut self, identity: &ClientIdentity) {
        if let Some(log) = &mut self.log {
            log.note(|text, _| push_removal_line(text, identity));
        }
    }

    pub(super) fn lapse(&mut self, now: u64) {
        while self.order.first().is_some_and(|(until, _)| *until <= now) {
            if let Some((_, identity)) = self.order.pop_first() {
                self.by_identity.remove(&identity);
            }
        }
    }

    pub(super) fn next_lapse(&self) -> u64 {
        self.order.first().map_or(u64::MAX, |(until, _)| *until)
    }

    pub(super) fn fit(&mut self, room: usize) {
        while self.by_identity.len() > room {
            let Some((_, identity)) = self.order.pop_first() else {
                return;
            };
            self.by_identity.remove(&identity);
            self.log_removal(&identity);
        }
    }

    pub(super) fn len(&self) -> usize {
        self.by_identity.len()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&ClientIdentity, End)> {
        self.by_identity
            .iter()
            .map(|(identity, end)| (identity, *end))
    }

    pub(super) fn shrink_if_sparse(&mut self) {
        shrink_if_sparse(&mut self.by_identity);
    }
}

/// A file of its own: releases without it would refuse a lease file with such lines.
const ENDED_HEADER: &str = "ONETDNS-DHCP4-ENDED-V1\n";

pub fn ended_file(lease_file: &Path) -> PathBuf {
    let mut name = lease_file.as_os_str().to_owned();
    name.push(".ended");
    name.into()
}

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

/// `identity changed until`, the last in wall-clock seconds.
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

#[cfg(test)]
#[path = "../../tests/unit/dhcp/ended.rs"]
mod tests;
