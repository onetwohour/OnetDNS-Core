use std::sync::{Arc, Mutex};

use onetdns_authority::{Zone, ZoneStore};
use onetdns_core::SnapshotCell;
use onetdns_proto::Name;

use super::notify::NotifySender;
use super::signing::ZoneSigners;
use super::sources::RunningSource;
use super::{moved_zones, Keeper, ZoneJournalMap};
use crate::keeper::is_member;

/// The only lock for changing zones. While holding it, take no lock that comes back for it.
pub type SharedLedger = Arc<Mutex<ZoneLedger>>;

#[derive(Default)]
pub struct ZoneLedger {
    pub journals: ZoneJournalMap,
    /// In config order: of two sources that give a zone of one name, the later one's is served.
    sources: Vec<SourceEntry>,
}

/// `waiting` holds zones whose name another zone has.
#[derive(Clone)]
pub(super) struct SourceEntry {
    pub(super) running: Arc<RunningSource>,
    pub(super) waiting: Arc<ZoneStore>,
}

impl SourceEntry {
    fn given<'a>(&'a self, store: &'a ZoneStore) -> impl Iterator<Item = &'a Zone> {
        store
            .zones()
            .filter(|zone| zone.source_name() == Some(self.running.name()))
            .chain(self.waiting.zones())
    }
}

pub struct Basis {
    pub(super) store: Arc<ZoneStore>,
    pub(super) signers: Arc<ZoneSigners>,
    sources: Vec<SourceEntry>,
}

/// Equal while neither the zones served nor those waiting changed.
impl PartialEq for Basis {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.store, &other.store)
            && Arc::ptr_eq(&self.signers, &other.signers)
            && self.waiting().eq(other.waiting())
    }
}

impl Basis {
    fn waiting(&self) -> impl Iterator<Item = *const ZoneStore> + '_ {
        let sources = self.sources.iter();
        sources.map(|source| Arc::as_ptr(&source.waiting))
    }

    pub(super) fn given_by(&self, source: &RunningSource) -> impl Iterator<Item = &Zone> {
        let mut sources = self.sources.iter();
        let entry = sources.find(|entry| entry.running.name() == source.name());
        entry.into_iter().flat_map(|entry| entry.given(&self.store))
    }
}

impl ZoneLedger {
    pub(super) fn basis(&self, store: Arc<ZoneStore>, signers: Arc<ZoneSigners>) -> Basis {
        Basis {
            store,
            signers,
            sources: self.sources.clone(),
        }
    }

    pub fn running(&self) -> Vec<Arc<RunningSource>> {
        self.sources
            .iter()
            .map(|source| source.running.clone())
            .collect()
    }

    /// None once the config no longer has `source`.
    pub(super) fn place_of(&self, source: &Arc<RunningSource>) -> Option<usize> {
        self.sources
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.running, source))
    }

    fn place_named(&self, name: &str) -> Option<usize> {
        self.sources
            .iter()
            .position(|entry| entry.running.name() == name)
    }

    pub(super) fn given_by<'a>(
        &'a self,
        store: &'a ZoneStore,
        place: usize,
    ) -> impl Iterator<Item = &'a Zone> {
        self.sources[place].given(store)
    }

    pub(super) fn given_at<'a>(
        &'a self,
        store: &'a ZoneStore,
        place: usize,
        origin: &Name,
    ) -> Option<&'a Zone> {
        let source = &self.sources[place];
        store
            .zone_exact(origin)
            .filter(|zone| zone.source_name() == Some(source.running.name()))
            .or_else(|| source.waiting.zone_exact(origin))
    }

    /// A build of the store goes by the same order.
    fn keeps_name(&self, served: &Zone, place: usize) -> bool {
        match Keeper::of(served) {
            Keeper::Config | Keeper::Publisher => true,
            Keeper::Primary => !is_member(served),
            Keeper::Memory => false,
            Keeper::Directory | Keeper::External => {
                self.giver(served).is_some_and(|giver| giver > place)
            }
        }
    }

    fn giver(&self, zone: &Zone) -> Option<usize> {
        self.place_named(zone.source_name()?)
    }

    /// Returns the zones that waited for those names.
    fn release(&mut self, origins: &[Name]) -> Vec<Zone> {
        let mut released = vec![Vec::new(); self.sources.len()];
        let mut zones = Vec::new();
        for origin in origins {
            let mut waiting = self.sources.iter().enumerate().rev();
            let found = waiting
                .find_map(|(place, source)| Some((place, source.waiting.zone_exact(origin)?)));
            if let Some((place, zone)) = found {
                released[place].push(origin.clone());
                zones.push(zone.clone());
            }
        }
        for (place, origins) in released.iter().enumerate() {
            self.rewait(place, origins, Vec::new());
        }
        zones
    }

    pub(super) fn give(
        &mut self,
        store: &ZoneStore,
        place: usize,
        gone: &[Name],
        given: Vec<Zone>,
    ) -> (Vec<Name>, Vec<Zone>) {
        let running = self.sources[place].running.clone();
        let ours = |zone: &&Zone| zone.source_name() == Some(running.name());
        let (freed, unwaited): (Vec<Name>, Vec<Name>) = gone
            .iter()
            .cloned()
            .partition(|origin| store.zone_exact(origin).filter(ours).is_some());

        let mut served = Vec::new();
        let mut waiting = vec![Vec::new(); self.sources.len()];
        for zone in given {
            let other = store.zone_exact(zone.origin()).filter(|held| !ours(held));
            match other {
                Some(held) if self.keeps_name(held, place) => waiting[place].push(zone),
                Some(held) => {
                    if let Some(giver) = self.giver(held) {
                        waiting[giver].push(held.clone());
                    }
                    served.push(zone);
                }
                None => served.push(zone),
            }
        }
        self.rewait(place, &unwaited, Vec::new());
        for (place, zones) in waiting.into_iter().enumerate() {
            self.rewait(place, &[], zones);
        }
        served.extend(self.release(&freed));
        (freed, served)
    }

    fn rewait(&mut self, place: usize, gone: &[Name], zones: Vec<Zone>) {
        if gone.is_empty() && zones.is_empty() {
            return;
        }
        let source = &mut self.sources[place];
        warn_of_waiting(&source.running, &source.waiting, zones.iter());
        source.waiting = Arc::new(source.waiting.with_changes(gone, zones));
    }

    pub(super) fn run(&mut self, sources: Vec<SourceEntry>) {
        for old in &self.sources {
            let name = old.running.name();
            if !sources.iter().any(|source| source.running.name() == name) {
                onetdns_core::info!(
                    event = "authority.source_watch_retired",
                    source = %name,
                    "Stopped watching DNS zone sources removed from the configuration"
                );
            }
        }
        let nothing = Arc::default();
        for source in &sources {
            let name = source.running.name();
            let old = self.place_named(name);
            if old.is_none() {
                onetdns_core::info!(
                    event = "authority.source_watch_started",
                    source = %name,
                    "Started watching DNS zone sources"
                );
            }
            let waited = old.map_or(&nothing, |place| &self.sources[place].waiting);
            warn_of_waiting(&source.running, waited, source.waiting.zones());
        }
        self.sources = sources;
    }
}

fn warn_of_waiting<'z>(
    source: &RunningSource,
    waited: &ZoneStore,
    waiting: impl Iterator<Item = &'z Zone>,
) {
    let mut new = waiting
        .map(Zone::origin)
        .filter(|origin| waited.zone_exact(origin).is_none());
    if let Some(origin) = new.next() {
        onetdns_core::warn!(
            event = "authority.source_zones_waiting",
            source = %source.name(),
            origin = %origin.to_ascii_lower(),
            zones = 1 + new.count(),
            "Not serving DNS zones of a source, as other zones already have their names"
        );
    }
}

pub(crate) fn remove_zones(
    store: &SnapshotCell<ZoneStore>,
    ledger: &mut ZoneLedger,
    notify: &NotifySender,
    origins: &[Name],
) {
    let waited = ledger.release(origins);
    replace_zones(store, ledger, notify, origins, waited);
}

/// Drops the IXFR journal of every zone that goes or changes, even with its serial kept.
pub(super) fn replace_zones(
    store: &SnapshotCell<ZoneStore>,
    ledger: &mut ZoneLedger,
    notify: &NotifySender,
    gone: &[Name],
    zones: Vec<Zone>,
) {
    if gone.is_empty() && zones.is_empty() {
        return;
    }
    for origin in gone.iter().chain(zones.iter().map(Zone::origin)) {
        ledger.journals.remove(&origin.canonical_key());
    }
    let moved = moved_zones(&store.load(), zones.iter());
    store.update(|current| current.with_changes(gone, zones));
    for (origin, serial) in moved {
        notify.enqueue(&origin, serial);
    }
}

#[cfg(test)]
#[path = "../tests/unit/ledger.rs"]
mod tests;
