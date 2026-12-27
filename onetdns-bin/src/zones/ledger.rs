//! What stands behind the zones served: their IXFR journals, and the zones the running sources give
//! under names another zone is served at.

use std::sync::{Arc, Mutex};

use onetdns_authority::{Zone, ZoneStore};
use onetdns_core::SnapshotCell;
use onetdns_proto::Name;

use super::notify::NotifySender;
use super::secondary::is_member;
use super::sources::RunningSource;
use super::{moved_zones, Keeper, ZoneJournalMap};

/// This Mutex is the only lock for changing the zone store: dynamic update, the management API, the
/// zone watch, secondary transfers, and config rebuilds all take it.
///
/// It may be taken while holding an outer lock such as the config lock. While holding it, take only
/// locks that never come back for it, such as the NOTIFY queue.
pub(crate) type SharedLedger = Arc<Mutex<ZoneLedger>>;

#[derive(Default)]
pub(crate) struct ZoneLedger {
    pub(crate) journals: ZoneJournalMap,
    /// In config order: of two sources that give a zone of one name, the later one's is served.
    sources: Vec<SourceEntry>,
}

/// A running source, and the zones it gives that wait because another zone has their name.
pub(super) struct SourceEntry {
    pub(super) running: Arc<RunningSource>,
    pub(super) waiting: Arc<ZoneStore>,
}

/// What a build was made over: the zones served and the zones waiting. Equal while neither changed.
pub(crate) struct Basis(Vec<Arc<ZoneStore>>);

impl PartialEq for Basis {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .all(|(one, other)| Arc::ptr_eq(one, other))
    }
}

impl ZoneLedger {
    /// `store` is what is served now.
    pub(crate) fn basis(&self, store: Arc<ZoneStore>) -> Basis {
        let waiting = self.sources.iter().map(|source| source.waiting.clone());
        Basis(std::iter::once(store).chain(waiting).collect())
    }

    pub(crate) fn running(&self) -> Vec<Arc<RunningSource>> {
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

    pub(super) fn place_named(&self, name: &str) -> Option<usize> {
        self.sources
            .iter()
            .position(|entry| entry.running.name() == name)
    }

    /// What the source at `place` gives, served or waiting.
    pub(super) fn given_by<'a>(
        &'a self,
        store: &'a ZoneStore,
        place: usize,
    ) -> impl Iterator<Item = &'a Zone> {
        let source = &self.sources[place];
        store
            .zones()
            .filter(|zone| zone.source_name() == Some(source.running.name()))
            .chain(source.waiting.zones())
    }

    /// The zone the source at `place` gives under `origin`.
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

    /// Whether `served` keeps its name when the source at `place` gives a zone under it too. A
    /// build of the store goes by the same order.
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

    /// The zones served at `origins` go. Returns the zones that waited for those names, each from
    /// the last source that has one, to be served in their place.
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

    /// Takes what the source at `place` gives now: `gone` no longer, `given` new or changed.
    /// Returns the names it no longer serves, and the zones to serve.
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

    /// Puts `sources`, which the store about to be served was built from, in place of those
    /// running.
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

/// Names the zones of `source` that begin to wait, which its administrator expects to be served.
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

/// Stops serving the zones at `origins`. A name a source has a zone waiting for is served from
/// there.
pub(crate) fn remove_zones(
    store: &SnapshotCell<ZoneStore>,
    ledger: &mut ZoneLedger,
    notify: &NotifySender,
    origins: &[Name],
) {
    let waited = ledger.release(origins);
    replace_zones(store, ledger, notify, origins, waited);
}

/// Stops serving the zones at `gone` and serves `zones`, in one store change. The IXFR journal of
/// every zone that goes or changes is dropped, even when its serial stayed, since it ends at
/// content no longer served. Zones that are new or whose serial changed are queued for NOTIFY.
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
