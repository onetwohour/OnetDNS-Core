//! When each secondary zone is checked, and the order waiting transfers start in.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_authority::budget;
use onetdns_core::memory::{map_entry_bytes, queue_entry_bytes, tree_bytes, Share};
use onetdns_core::shrink_if_sparse;
use onetdns_proto::{Name, Soa};

use crate::zones::secondary::{SecondaryRefreshJob, XferEntry, XferRole};

/// Where a zone's refresh stands.
#[derive(Clone, Copy)]
enum Stage {
    /// Checked next at this time; listed in `Schedule::due`.
    Idle(u64),
    /// A transfer waits for a connection under this key in `Schedule::waiting`.
    Waiting(WaitKey),
    /// The job is with the prober, the admission, or a parser.
    Out,
}

/// How a check ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Checked {
    Failed,
    Unchanged,
    /// A newer zone or member list was taken.
    Updated,
}

/// NOTIFY'd transfers and zones not held yet go before the rest; within a lane, by arrival.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Lane {
    Priority,
    Background,
}

type WaitKey = (Lane, u64);

pub(super) struct Tracked {
    pub(super) entry: Arc<XferEntry>,
    /// Orders zones due at the same second by when they were added.
    arrival: u64,
    stage: Stage,
    /// The held zone is dropped once this time has passed; listed in `Schedule::expiring`. None
    /// while nothing is held.
    pub(super) expires: Option<u64>,
    /// Uptime second of the last good check, negative when that was before boot. The zone's
    /// `.state` file holds it on the wall clock.
    pub(super) refreshed: Option<i64>,
    /// NOTIFY arrived: the next job goes first, and the zone is checked again once the job out
    /// returns.
    urgent: bool,
    /// NOTIFY moves the next check no earlier than this: the end of the last check plus
    /// `notify_wait`.
    pub(super) notify_at: u64,
    /// Doubles with each check a NOTIFY asked for that found nothing new, up to the regular delay.
    /// A check that takes a newer zone or that no NOTIFY asked for clears it.
    notify_wait: u64,
    pub(super) listed: Option<Box<Listed>>,
}

pub(super) struct Listed {
    pub(super) soa: Option<Box<Soa>>,
    pub(super) members: Share,
}

fn member_bytes(name: &Name) -> usize {
    let arc = 2 * size_of::<usize>();
    let (_, due) = tree_bytes::<(u64, u64), Arc<XferEntry>>();
    let (_, waiting) = tree_bytes::<WaitKey, (SecondaryRefreshJob, Option<u32>)>();
    let in_line = queue_entry_bytes::<SecondaryRefreshJob>();
    (arc + size_of::<XferEntry>())
        + (arc + name.as_uncompressed_wire().len()).next_multiple_of(align_of::<usize>())
        + map_entry_bytes::<(Name, Tracked)>()
        + due
        + due.max(waiting).max(in_line)
}

impl Tracked {
    /// A member that left and came back is a new entry, so a job made before it left does not
    /// count.
    fn owns(&self, job: &SecondaryRefreshJob) -> bool {
        Arc::ptr_eq(&self.entry, &job.entry)
    }

    fn expire_at(
        &mut self,
        expiring: &mut BTreeMap<(u64, u64), Arc<XferEntry>>,
        expires: Option<u64>,
    ) {
        if let Some(at) = self.expires.take() {
            expiring.remove(&(at, self.arrival));
        }
        self.expires = expires;
        if let Some(at) = expires {
            expiring.insert((at, self.arrival), self.entry.clone());
        }
    }
}

/// Every zone's stage. Idle zones are kept in check order, held zones in expiry order, and waiting
/// transfers in lane order, so a round touches only the zones that are due, not every zone a
/// catalog lists.
#[derive(Default)]
pub(super) struct Schedule {
    pub(super) zones: HashMap<Name, Tracked>,
    due: BTreeMap<(u64, u64), Arc<XferEntry>>,
    /// Kept apart from checks, so a zone whose checks cannot finish still expires on time.
    expiring: BTreeMap<(u64, u64), Arc<XferEntry>>,
    /// With the primary's serial, unless its answer was cut short.
    waiting: BTreeMap<WaitKey, (SecondaryRefreshJob, Option<u32>)>,
    /// How many zones each primary serves; its SOA queries are paced by that count.
    primaries: HashMap<SocketAddr, usize>,
    arrivals: u64,
}

impl Schedule {
    /// `expires` is when the zone held, if one is, expires.
    pub(super) fn add(
        &mut self,
        entry: Arc<XferEntry>,
        next_check: u64,
        expires: Option<u64>,
    ) -> &mut Tracked {
        self.arrivals += 1;
        let arrival = self.arrivals;
        self.due.insert((next_check, arrival), entry.clone());
        let mut zone = Tracked {
            entry: entry.clone(),
            arrival,
            stage: Stage::Idle(next_check),
            expires: None,
            refreshed: None,
            urgent: false,
            notify_at: 0,
            notify_wait: 0,
            listed: None,
        };
        zone.expire_at(&mut self.expiring, expires);
        *self.primaries.entry(entry.primary_addr()).or_default() += 1;
        self.zones
            .entry(entry.name.clone())
            .insert_entry(zone)
            .into_mut()
    }

    pub(super) fn len(&self) -> usize {
        self.zones.len()
    }

    /// How many zones `primary` serves.
    pub(super) fn zones_at(&self, primary: SocketAddr) -> usize {
        self.primaries.get(&primary).copied().unwrap_or(0)
    }

    pub(super) fn current(&self, job: &SecondaryRefreshJob) -> Option<&Tracked> {
        self.zones
            .get(&job.entry.name)
            .filter(|zone| zone.owns(job))
    }

    pub(super) fn is_current(&self, job: &SecondaryRefreshJob) -> bool {
        self.current(job).is_some()
    }

    /// When the zone of `entry` was due, when its held copy expires, and when it was last
    /// refreshed, if this schedule tracked the zone in the same role. A zone with a job out or
    /// waiting is due at once.
    pub(super) fn timers(
        &self,
        entry: &XferEntry,
        now: u64,
    ) -> Option<(u64, Option<u64>, Option<i64>)> {
        let zone = self
            .zones
            .get(&entry.name)
            .filter(|zone| zone.entry.role == entry.role)?;
        let due = match zone.stage {
            Stage::Idle(at) => at,
            Stage::Waiting(_) | Stage::Out => now,
        };
        Some((due, zone.expires, zone.refreshed))
    }

    /// It went first from the start, or NOTIFY arrived since.
    pub(super) fn goes_first(&self, job: &SecondaryRefreshJob) -> bool {
        job.priority || self.current(job).is_some_and(|zone| zone.urgent)
    }

    /// The next zone due by `now`, handed out as a new job.
    pub(super) fn pop_due(&mut self, now: u64) -> Option<SecondaryRefreshJob> {
        let (&(at, _), _) = self.due.first_key_value()?;
        if at > now {
            return None;
        }
        let (_, entry) = self.due.pop_first()?;
        let zone = self.zones.get_mut(&entry.name)?;
        zone.stage = Stage::Out;
        Some(SecondaryRefreshJob::new(
            entry,
            std::mem::take(&mut zone.urgent),
        ))
    }

    /// The first second a held zone counts as expired: once its expiry has passed.
    fn first_expiry(&self) -> Option<u64> {
        let (&(at, _), _) = self.expiring.first_key_value()?;
        Some(at.saturating_add(1))
    }

    /// The first second a zone comes due or expires.
    pub(super) fn wake_at(&self) -> Option<u64> {
        let due = self.due.first_key_value().map(|(&(at, _), _)| at);
        due.into_iter().chain(self.first_expiry()).min()
    }

    /// The next held zone past its expiry at `now`; it no longer counts as held.
    pub(super) fn pop_expired(&mut self, now: u64) -> Option<Arc<XferEntry>> {
        if self.first_expiry()? > now {
            return None;
        }
        let (_, entry) = self.expiring.pop_first()?;
        if let Some(zone) = self.zones.get_mut(&entry.name) {
            zone.expires = None;
        }
        Some(entry)
    }

    pub(super) fn wait(&mut self, mut job: SecondaryRefreshJob, remote_serial: Option<u32>) {
        let Some(zone) = self
            .zones
            .get_mut(&job.entry.name)
            .filter(|zone| zone.owns(&job))
        else {
            return;
        };
        job.priority |= zone.urgent;
        let lane = if job.priority {
            Lane::Priority
        } else {
            Lane::Background
        };
        self.arrivals += 1;
        let key = (lane, self.arrivals);
        zone.stage = Stage::Waiting(key);
        self.waiting.insert(key, (job, remote_serial));
    }

    /// The first waiting transfer; one in the background lane only if `background` allows.
    pub(super) fn pop_waiting(
        &mut self,
        background: bool,
    ) -> Option<(SecondaryRefreshJob, Option<u32>)> {
        let (&(lane, _), _) = self.waiting.first_key_value()?;
        if lane == Lane::Background && !background {
            return None;
        }
        let (_, waiting) = self.waiting.pop_first()?;
        self.zones.get_mut(&waiting.0.entry.name)?.stage = Stage::Out;
        Some(waiting)
    }

    /// NOTIFY: an idle zone is checked now, or at `notify_at`, and a waiting transfer moves to the
    /// priority lane. A zone with a job out is checked again once the job returns.
    pub(super) fn kick(&mut self, origin: &Name, now: u64) {
        let Some(zone) = self.zones.get_mut(origin) else {
            return;
        };
        zone.urgent = true;
        match zone.stage {
            Stage::Idle(at) => {
                let to = now.max(zone.notify_at);
                if to < at {
                    if let Some(entry) = self.due.remove(&(at, zone.arrival)) {
                        self.due.insert((to, zone.arrival), entry);
                    }
                    zone.stage = Stage::Idle(to);
                }
            }
            Stage::Waiting(key) if key.0 == Lane::Background => {
                if let Some((mut job, remote_serial)) = self.waiting.remove(&key) {
                    job.priority = true;
                    self.arrivals += 1;
                    let key = (Lane::Priority, self.arrivals);
                    zone.stage = Stage::Waiting(key);
                    self.waiting.insert(key, (job, remote_serial));
                }
            }
            Stage::Waiting(_) | Stage::Out => {}
        }
    }

    /// Idle again: checked after `delay`, or at `notify_at` if NOTIFY arrived while the job was out.
    /// `expire` is the SOA expire of the zone held now, if one is.
    pub(super) fn finish(
        &mut self,
        job: &SecondaryRefreshJob,
        now: u64,
        checked: Checked,
        delay: u64,
        expire: Option<u64>,
    ) {
        let Some(zone) = self
            .zones
            .get_mut(&job.entry.name)
            .filter(|zone| zone.owns(job))
        else {
            return;
        };
        zone.notify_wait = if job.notified && checked != Checked::Updated {
            zone.notify_wait.saturating_mul(2).max(1).min(delay)
        } else {
            0
        };
        zone.notify_at = now.saturating_add(zone.notify_wait);
        let next_check = if zone.urgent {
            zone.notify_at
        } else {
            now.saturating_add(delay)
        };
        // A failed check leaves the expiry where the last good one set it.
        let expires = expire.map(|expire| match zone.expires {
            Some(at) if checked == Checked::Failed => at,
            _ => now.saturating_add(expire),
        });
        zone.expire_at(&mut self.expiring, expires);
        if checked != Checked::Failed {
            zone.refreshed = Some(now as i64);
        }
        zone.stage = Stage::Idle(next_check);
        self.due
            .insert((next_check, zone.arrival), zone.entry.clone());
    }

    pub(super) fn pay_for_members(&mut self, catalog: &Name, members: &[Name]) -> bool {
        let Some(zone) = self.zones.get_mut(catalog) else {
            return false;
        };
        let listed = zone.listed.get_or_insert_with(|| {
            Box::new(Listed {
                soa: None,
                members: budget::share(),
            })
        });
        let bytes = members.iter().map(member_bytes).sum();
        listed.members.resize(listed.members.held(), bytes)
    }

    /// Drops the members `catalog` no longer lists, with their place in `due` or `waiting`, in
    /// `expiring`, and in `primaries`.
    pub(super) fn remove_members(
        &mut self,
        catalog: &Name,
        members: &[Name],
    ) -> Vec<Arc<XferEntry>> {
        let leaving: Vec<Name> = self
            .zones
            .iter()
            .filter(|(origin, zone)| {
                matches!(&zone.entry.role, XferRole::Member(owner) if owner == catalog)
                    && members.binary_search(*origin).is_err()
            })
            .map(|(origin, _)| origin.clone())
            .collect();
        let gone = leaving
            .into_iter()
            .filter_map(|origin| {
                let zone = self.zones.remove(&origin)?;
                if let Some(at) = zone.expires {
                    self.expiring.remove(&(at, zone.arrival));
                }
                if let Some(count) = self.primaries.get_mut(&zone.entry.primary_addr()) {
                    *count -= 1;
                }
                match zone.stage {
                    Stage::Idle(at) => {
                        self.due.remove(&(at, zone.arrival));
                    }
                    Stage::Waiting(key) => {
                        self.waiting.remove(&key);
                    }
                    Stage::Out => {}
                }
                Some(zone.entry)
            })
            .collect();
        shrink_if_sparse(&mut self.zones);
        gone
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/zones/secondary/refresh/schedule.rs"]
mod tests;
