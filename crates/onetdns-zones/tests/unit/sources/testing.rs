use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::MutexExt;
use onetdns_proto::Name;

use crate::notify::NotifySender;
use crate::testing::{built_from, serving, started, tiny_zone_text, unresolved};
use crate::{CatalogSerials, ZoneState};

pub(crate) struct Script {
    pub(crate) given: Mutex<Result<Vec<Zone>, String>>,
    pub(crate) reads: AtomicUsize,
}

impl Script {
    pub(crate) fn giving(zones: impl IntoIterator<Item = Zone>) -> Arc<Self> {
        Arc::new(Self {
            given: Mutex::new(Ok(zones.into_iter().collect())),
            reads: AtomicUsize::new(0),
        })
    }

    pub(crate) fn now_gives(&self, zones: impl IntoIterator<Item = Zone>) {
        *self.given.lock_recover() = Ok(zones.into_iter().collect());
    }
}

pub(crate) struct Scripted(Arc<Script>);

impl ZoneSource for Scripted {
    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        self.0.reads.fetch_add(1, Ordering::SeqCst);
        let given = self.0.given.lock_recover().clone()?;
        Ok(Some(given.into_iter().collect()))
    }

    fn describe(&self) -> String {
        "script".into()
    }
}

pub(crate) fn spec(name: &str, key: &str, script: &Arc<Script>) -> SourceSpec<'static> {
    let script = script.clone();
    SourceSpec {
        setting: "script",
        name: name.into(),
        key: key.into(),
        open: Box::new(move |_, _| Ok(Box::new(Scripted(script.clone())))),
    }
}

pub(crate) fn started_with<'s>(
    cfg: &Config,
    sources: impl IntoIterator<Item = (&'s str, &'s Arc<Script>)>,
) -> ZoneState {
    let zones = serving(ZoneStore::default(), CatalogSerials::beside(None));
    let specs = sources
        .into_iter()
        .map(|(name, script)| spec(name, name, script))
        .collect();
    let read = read_specs(
        specs,
        ZonemdPolicy::of(cfg),
        &[],
        &zones.shutdown,
        unresolved,
    )
    .unwrap();
    built_from(&zones, cfg, &read).unwrap();
    zones
}

pub(crate) fn refresh(zones: &ZoneState, name: &str) {
    let running = zones.ledger.lock_recover().running();
    let source = running.iter().find(|source| source.name() == name);
    source.unwrap().refresh(zones);
}

pub(crate) fn zone_name(origin: &str) -> Name {
    Name::from_str(origin).unwrap()
}

pub(crate) fn served(zones: &ZoneState, origin: &str) -> Option<(u32, Option<String>)> {
    let store = zones.store.load();
    let zone = store.zone_exact(&zone_name(origin))?;
    Some((zone.soa().serial, zone.source_name().map(str::to_string)))
}

pub(crate) fn quiet(zones: ZoneState) -> ZoneState {
    ZoneState {
        notify: NotifySender::queue_only(),
        ..zones
    }
}

pub(crate) fn directory(origins: &[&str]) -> (ScratchDir, Config, ZoneState) {
    let dir = ScratchDir::new();
    for origin in origins {
        let file = dir.join(format!("{origin}.zone"));
        std::fs::write(file, tiny_zone_text(origin, 1)).unwrap();
    }
    let config = Config {
        zones_dir: Some(dir.to_path_buf()),
        ..Config::default()
    };
    let zones = started(&config);
    for origin in origins {
        assert_eq!(
            served(&zones, origin),
            Some((1, Some(dir_source_name(&dir)))),
            "빌드가 디렉터리에서 읽은 {origin} 영역을 싣지 않았다"
        );
    }
    (dir, config, zones)
}

pub(crate) fn read_before(running: Arc<RunningSource>, read: &ZoneStore) -> SourceRead {
    let given = Given::checked(read, &running.name, running.zonemd);
    SourceRead { running, given }
}
