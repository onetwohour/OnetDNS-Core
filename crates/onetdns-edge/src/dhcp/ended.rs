//! Leases that ended before their time, kept until they would have ended: a peer may still hold a
//! copy, and the record outranks it so the copy does not bring the lease back.

use std::collections::{BTreeSet, HashMap};

use onetdns_core::shrink_if_sparse;

use super::message::ClientIdentity;

/// The end of a lease that ended early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct End {
    /// Unix millisecond of the end, on the scale of a lease's `changed`.
    pub(super) changed: u64,
    /// Uptime second the lease would have ended; no copy of it outlives that.
    pub(super) until: u64,
}

/// In memory only. Records share the budget of remote input with live state, which takes their
/// room first; the one that lapses soonest goes first.
#[derive(Default)]
pub(super) struct Ended {
    by_identity: HashMap<ClientIdentity, End>,
    /// (until, identity), soonest first.
    order: BTreeSet<(u64, ClientIdentity)>,
}

impl Ended {
    pub(super) fn get(&self, identity: &ClientIdentity) -> Option<End> {
        self.by_identity.get(identity).copied()
    }

    pub(super) fn note(&mut self, identity: ClientIdentity, end: End) {
        self.forget(&identity);
        self.order.insert((end.until, identity.clone()));
        self.by_identity.insert(identity, end);
    }

    /// Forgets `identity`, which holds a lease again.
    pub(super) fn forget(&mut self, identity: &ClientIdentity) {
        if let Some(end) = self.by_identity.remove(identity) {
            self.order.remove(&(end.until, identity.clone()));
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
}
