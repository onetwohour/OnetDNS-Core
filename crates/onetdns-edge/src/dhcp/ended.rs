//! Leases that ended before their time, kept until they would have ended: a peer may still hold a
//! copy, and the record outranks it so the copy does not bring the lease back.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use onetdns_core::shrink_if_sparse;

use super::message::ClientIdentity;
use super::store::{ended_file_text, push_end_line, push_removal_line, read_ended};
use super::Lease;
use crate::lease_log::LeaseLog;
use crate::ordered_file::StagedWrite;

/// The end of a lease that ended early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct End {
    /// Unix millisecond of the end, on the scale of a lease's `changed`.
    pub(super) changed: u64,
    /// Uptime second the lease would have ended; no copy of it outlives that.
    pub(super) until: u64,
}

/// Records share the budget of remote input with live state, which takes their room first; the one
/// that lapses soonest goes first. They are saved beside the lease file, so a restart keeps them.
#[derive(Default)]
pub(super) struct Ended {
    by_identity: HashMap<ClientIdentity, End>,
    /// (until, identity), soonest first.
    order: BTreeSet<(u64, ClientIdentity)>,
    /// Takes no line for a lapsed record: the reader drops those itself.
    log: Option<LeaseLog>,
}

impl Ended {
    /// Reads the records saved at `path`. A file it cannot read loses them, and the first save
    /// writes it over: records only keep copies on peers from bringing leases back, and the lease
    /// file still says which addresses are out.
    pub(super) fn load(path: Option<PathBuf>) -> Self {
        let mut ended = Self::default();
        if let Some(path) = path {
            ended.read(&path);
            ended.log = Some(LeaseLog::new(path));
        }
        ended
    }

    /// Replaces the records with what `path` holds, unless it is missing or cannot be read.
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

    /// Moves the file to `path`, which the next save writes whole.
    pub(super) fn move_to(&mut self, path: Option<PathBuf>) {
        self.log = path.map(LeaseLog::new);
    }

    /// Leaves the file to another process, as [`LeaseLog::lend`].
    pub(super) fn lend(&mut self) {
        if let Some(log) = &mut self.log {
            log.lend();
        }
    }

    /// Reads the lent file again in place of the records in memory, which stay when it is missing
    /// or cannot be read; either way the next save writes it whole.
    pub(super) fn take_back(&mut self) {
        let Some(log) = self.log.as_mut().filter(|log| log.lent()) else {
            return;
        };
        log.take_back();
        let path = log.path().to_path_buf();
        self.read(&path);
    }

    /// The write for the records changed since the last call, as [`LeaseLog::stage`].
    pub(super) fn stage(&mut self) -> Option<StagedWrite> {
        let records = &self.by_identity;
        self.log
            .as_mut()?
            .stage(records.len(), |clocks| ended_file_text(clocks, records))
    }

    /// Settles a lease and a record of one client read from their two files, as a stop between
    /// the two writes of a save leaves both: the record ends a lease saved with an earlier change,
    /// and goes otherwise. A lease saved without a change stays, since the record may be older: a
    /// release that kept no records may have given it. Returns the clients whose lease ends.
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

    /// Forgets `identity`, which holds a lease again.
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

    /// Drops the records that lapsed by `now`.
    pub(super) fn lapse(&mut self, now: u64) {
        while self.order.first().is_some_and(|(until, _)| *until <= now) {
            if let Some((_, identity)) = self.order.pop_first() {
                self.by_identity.remove(&identity);
            }
        }
    }

    /// The uptime second the next record lapses.
    pub(super) fn next_lapse(&self) -> u64 {
        self.order.first().map_or(u64::MAX, |(until, _)| *until)
    }

    /// Gives up the records that lapse soonest until at most `room` are left.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(last: u8) -> ClientIdentity {
        ClientIdentity::Hardware([0, 0, 0, 0, 0, last])
    }

    fn kept(ended: &Ended) -> Vec<u8> {
        let mut kept: Vec<u8> = ended
            .iter()
            .map(|(identity, _)| match identity {
                ClientIdentity::Hardware(mac) => mac[5],
                ClientIdentity::Opaque(_) => unreachable!(),
            })
            .collect();
        kept.sort_unstable();
        assert_eq!(kept.len(), ended.order.len());
        kept
    }

    #[test]
    fn the_record_that_lapses_soonest_goes_first() {
        let mut ended = Ended::default();
        for (last, until) in [(1, 30), (2, 10), (3, u64::MAX)] {
            ended.note(identity(last), End { changed: 1, until });
        }
        ended.fit(2);
        assert_eq!(
            kept(&ended),
            [1, 3],
            "가장 먼저 끝날 기록부터 내줘야 합니다"
        );

        ended.note(
            identity(1),
            End {
                changed: 2,
                until: 40,
            },
        );
        assert_eq!(
            ended.get(&identity(1)),
            Some(End {
                changed: 2,
                until: 40
            })
        );
        ended.lapse(30);
        assert_eq!(
            kept(&ended),
            [1, 3],
            "다시 적은 기록은 새 끝 시각을 따라야 합니다"
        );
        assert_eq!(ended.next_lapse(), 40);
        ended.lapse(40);
        assert_eq!(kept(&ended), [3]);
        assert_eq!(ended.next_lapse(), u64::MAX);

        ended.forget(&identity(3));
        assert!(kept(&ended).is_empty());
    }

    /// The lines a save adds, without a rewrite, replay to the records in memory.
    #[test]
    fn the_file_says_what_the_records_say() {
        let dir = onetdns_core::test_scratch::ScratchDir::new();
        let path = dir.join("ended");
        let mut ended = Ended::load(Some(path.clone()));
        let save = |ended: &mut Ended| ended.stage().unwrap().write().unwrap();
        save(&mut ended);
        let now = onetdns_core::uptime().as_secs();
        for last in 1..=6 {
            let until = now + 100 + u64::from(last);
            ended.note(identity(last), End { changed: 1, until });
        }
        save(&mut ended);
        ended.forget(&identity(6));
        ended.fit(4);
        save(&mut ended);
        let mut read: Vec<u8> = read_ended(&path)
            .unwrap()
            .unwrap()
            .into_keys()
            .map(|identity| identity.hardware().unwrap()[5])
            .collect();
        read.sort_unstable();
        assert_eq!(read, [2, 3, 4, 5], "덧붙인 줄이 메모리의 기록과 다릅니다");
        assert_eq!(kept(&ended), read);
    }
}
