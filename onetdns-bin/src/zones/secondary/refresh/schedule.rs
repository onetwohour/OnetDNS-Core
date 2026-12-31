use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_authority::budget;
use onetdns_core::memory::{map_entry_bytes, queue_entry_bytes, tree_bytes, Share};
use onetdns_core::shrink_if_sparse;
use onetdns_proto::{Name, Soa};

use crate::zones::secondary::{
    SecondaryRefreshJob, XferEntry, XferRole, MAX_UNHELD_RETRY_SECS, MIN_CHECK_SECS,
};

#[derive(Clone, Copy)]
enum Stage {
    /// Listed in `Schedule::due`.
    Idle(u64),
    Waiting(WaitKey),
    Out,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Checked {
    Failed,
    Unchanged,
    Updated,
}

/// NOTIFY'd transfers and zones not held yet go before the rest; then by arrival.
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
    /// Listed in `Schedule::expiring`. None while nothing is held.
    pub(super) expires: Option<u64>,
    /// Uptime second of the last good check, negative when that was before boot.
    pub(super) refreshed: Option<i64>,
    /// The zone is checked again once the job out returns.
    urgent: bool,
    /// NOTIFY moves the next check no earlier than this.
    pub(super) notify_at: u64,
    /// Doubles with each check a NOTIFY asked for that found nothing new.
    notify_wait: u64,
    /// Doubles with each failed check while nothing is held, whose SOA would say when.
    unheld_retry: u64,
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
    /// A member that left and came back is a new entry, so an older job does not count.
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

#[derive(Default)]
struct Primary {
    zones: usize,
    /// With the serial it told, if it was asked and the answer held one.
    waiting: BTreeMap<WaitKey, (SecondaryRefreshJob, Option<u32>)>,
}

/// Kept in order, so a round touches only the zones due, not every one listed.
#[derive(Default)]
pub(super) struct Schedule {
    pub(super) zones: HashMap<Name, Tracked>,
    due: BTreeMap<(u64, u64), Arc<XferEntry>>,
    /// Apart from checks, so a zone whose checks cannot finish still expires on time.
    expiring: BTreeMap<(u64, u64), Arc<XferEntry>>,
    primaries: HashMap<SocketAddr, Primary>,
    arrivals: u64,
}

impl Schedule {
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
            unheld_retry: 0,
            listed: None,
        };
        zone.expire_at(&mut self.expiring, expires);
        let primary = self.primaries.entry(entry.primary_addr()).or_default();
        primary.zones += 1;
        self.zones
            .entry(entry.name.clone())
            .insert_entry(zone)
            .into_mut()
    }

    pub(super) fn len(&self) -> usize {
        self.zones.len()
    }

    pub(super) fn primaries(&self) -> usize {
        self.primaries.len()
    }

    pub(super) fn zones_at(&self, primary: SocketAddr) -> usize {
        self.primaries
            .get(&primary)
            .map_or(0, |primary| primary.zones)
    }

    pub(super) fn waiting_at(&self, primary: SocketAddr) -> usize {
        self.primaries
            .get(&primary)
            .map_or(0, |primary| primary.waiting.len())
    }

    pub(super) fn current(&self, job: &SecondaryRefreshJob) -> Option<&Tracked> {
        self.zones
            .get(&job.entry.name)
            .filter(|zone| zone.owns(job))
    }

    pub(super) fn is_current(&self, job: &SecondaryRefreshJob) -> bool {
        self.current(job).is_some()
    }

    /// A zone with a job out or waiting is due at once.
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

    pub(super) fn goes_first(&self, job: &SecondaryRefreshJob) -> bool {
        job.priority || self.current(job).is_some_and(|zone| zone.urgent)
    }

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

    /// Once its expiry has passed.
    fn first_expiry(&self) -> Option<u64> {
        let (&(at, _), _) = self.expiring.first_key_value()?;
        Some(at.saturating_add(1))
    }

    pub(super) fn wake_at(&self) -> Option<u64> {
        let due = self.due.first_key_value().map(|(&(at, _), _)| at);
        due.into_iter().chain(self.first_expiry()).min()
    }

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
        let primary = self.primaries.entry(job.entry.primary_addr()).or_default();
        primary.waiting.insert(key, (job, remote_serial));
    }

    pub(super) fn pop_waiting(
        &mut self,
        primary: SocketAddr,
    ) -> Option<(SecondaryRefreshJob, Option<u32>)> {
        let (_, waiting) = self.primaries.get_mut(&primary)?.waiting.pop_first()?;
        self.zones.get_mut(&waiting.0.entry.name)?.stage = Stage::Out;
        Some(waiting)
    }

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
                let primary = self.primaries.entry(zone.entry.primary_addr()).or_default();
                if let Some((mut job, remote_serial)) = primary.waiting.remove(&key) {
                    job.priority = true;
                    self.arrivals += 1;
                    let key = (Lane::Priority, self.arrivals);
                    zone.stage = Stage::Waiting(key);
                    primary.waiting.insert(key, (job, remote_serial));
                }
            }
            Stage::Waiting(_) | Stage::Out => {}
        }
    }

    pub(super) fn finish(
        &mut self,
        job: &SecondaryRefreshJob,
        now: u64,
        checked: Checked,
        delay: Option<u64>,
        expire: Option<u64>,
    ) {
        let Some(zone) = self
            .zones
            .get_mut(&job.entry.name)
            .filter(|zone| zone.owns(job))
        else {
            return;
        };
        zone.unheld_retry = match delay {
            Some(_) => 0,
            None => (2 * zone.unheld_retry).clamp(MIN_CHECK_SECS, MAX_UNHELD_RETRY_SECS),
        };
        let delay = delay.unwrap_or(zone.unheld_retry);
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
                if let Some(primary) = self.primaries.get_mut(&zone.entry.primary_addr()) {
                    if let Stage::Waiting(key) = zone.stage {
                        primary.waiting.remove(&key);
                    }
                    primary.zones -= 1;
                }
                if let Stage::Idle(at) = zone.stage {
                    self.due.remove(&(at, zone.arrival));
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
