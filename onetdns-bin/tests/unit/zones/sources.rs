use super::*;
use crate::config::{config_changed_keys, config_write_lock, hot_reload_groups, keys::ApplyGroup};
use crate::zones::testing::{applied, built_from, serving, started, tiny_zone, tiny_zone_text};
use crate::zones::{remove_zones, swap_zone, CatalogSerials};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::SnapshotCell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A source whose zones the test sets, and which counts how often it was read.
struct Script {
    given: Mutex<Result<Vec<Zone>, String>>,
    reads: AtomicUsize,
}

impl Script {
    fn giving(zones: impl IntoIterator<Item = Zone>) -> Arc<Self> {
        Arc::new(Self {
            given: Mutex::new(Ok(zones.into_iter().collect())),
            reads: AtomicUsize::new(0),
        })
    }

    fn now_gives(&self, zones: impl IntoIterator<Item = Zone>) {
        *self.given.lock_recover() = Ok(zones.into_iter().collect());
    }
}

struct Scripted(Arc<Script>);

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

/// The source `script` as a config names it; `key` changes when that config does.
fn spec(name: &str, key: &str, script: &Arc<Script>) -> SourceSpec<'static> {
    let script = script.clone();
    SourceSpec {
        setting: "script",
        name: name.into(),
        key: key.into(),
        open: Box::new(move || Ok(Box::new(Scripted(script.clone())))),
    }
}

/// Zones started from `cfg` and, in that order, the sources of these names.
fn started_with<'s>(
    cfg: &Config,
    sources: impl IntoIterator<Item = (&'s str, &'s Arc<Script>)>,
) -> ZoneState {
    let zones = serving(ZoneStore::default(), CatalogSerials::beside(None));
    let specs = sources
        .into_iter()
        .map(|(name, script)| spec(name, name, script))
        .collect();
    let read = read_specs(specs, ZonemdPolicy::of(cfg), &[]).unwrap();
    built_from(&zones, cfg, &read).unwrap();
    zones
}

/// The next look of the zone watch at the source of that name.
fn refresh(zones: &ZoneState, name: &str) {
    let running = zones.ledger.lock_recover().running();
    let source = running.iter().find(|source| source.name() == name);
    source.unwrap().refresh(zones);
}

fn zone_name(origin: &str) -> Name {
    Name::from_str(origin).unwrap()
}

/// The serial served at `origin`, and the source that gave it.
fn served(zones: &ZoneState, origin: &str) -> Option<(u32, Option<String>)> {
    let store = zones.store.load();
    let zone = store.zone_exact(&zone_name(origin))?;
    Some((zone.soa().serial, zone.source_name().map(str::to_string)))
}

/// `zones` with nothing queued for NOTIFY.
fn quiet(zones: ZoneState) -> ZoneState {
    ZoneState {
        notify: super::super::notify::NotifySender::queue_only(),
        ..zones
    }
}

#[test]
/// A name resolved when the source is made turns a lookup that fails once into a source that cannot
/// be opened, which fails the start.
fn an_etcd_source_named_by_host_is_made_without_resolving_the_name() {
    let mut cfg = Config {
        zones_etcd: Some("https://etcd.test:2379".into()),
        bootstrap: vec!["192.0.2.1".parse().unwrap()],
        ..Config::default()
    };
    assert!(
        source_specs(&cfg)[0].open().is_ok(),
        "이름으로 적은 etcd 원본을 이름을 풀어야 만들었습니다"
    );
    assert_eq!(check_sources(&cfg), Ok(()));
    cfg.bootstrap.clear();
    assert!(check_sources(&cfg).unwrap_err().starts_with("zones_etcd: "));
}

#[test]
/// A change to the SQL URL password alone opens the source again, while neither its name nor its
/// key holds the password.
fn sql_source_credentials_are_redacted_and_change_source_identity() {
    let with = |password: &str| Config {
        zones_postgres: Some(format!("postgres://dns:{password}@127.0.0.1/zones").into()),
        zones_mysql: Some(format!("mysql://dns:{password}@127.0.0.1/zones").into()),
        ..Config::default()
    };
    let identity = |cfg: &Config| -> (Vec<String>, Vec<String>) {
        source_specs(cfg)
            .into_iter()
            .map(|spec| (spec.name.to_string(), spec.key))
            .unzip()
    };
    let (applied, desired) = (with("old-secret"), with("new-secret"));
    let ((names, keys), (new_names, new_keys)) = (identity(&applied), identity(&desired));
    for text in names.iter().chain(&keys) {
        assert!(!text.contains("old-secret"), "{text}");
    }
    assert_eq!(names, new_names);
    for (old, new) in keys.iter().zip(&new_keys) {
        assert_ne!(old, new, "자격증명을 바꿔도 예전 연결로 계속 읽습니다");
    }
    assert_eq!(
        config_changed_keys(&applied, &desired),
        vec!["zones_mysql".to_string(), "zones_postgres".to_string()]
    );
    assert!(config_changed_keys(&desired, &with("new-secret")).is_empty());
}

#[test]
/// `bootstrap` belongs to the resolver chain, but an etcd server given by name is looked up there
/// too, and its running source keeps asking the servers it was opened with.
fn a_bootstrap_change_reopens_only_a_source_that_goes_by_it() {
    let with = |etcd: Option<&str>, bootstrap: &str| Config {
        zones_etcd: etcd.map(Into::into),
        zones_db: Some("zones.db".into()),
        bootstrap: vec![bootstrap.parse().unwrap()],
        ..Config::default()
    };
    for (etcd, rebuilt) in [(Some("https://etcd.test:2379"), true), (None, false)] {
        let (old, new) = (with(etcd, "192.0.2.1"), with(etcd, "192.0.2.2"));
        let changed = config_changed_keys(&old, &new);
        assert_eq!(changed, ["bootstrap"]);
        assert_eq!(
            hot_reload_groups(&old, &new, &changed).contains(&ApplyGroup::Authority),
            rebuilt,
            "{etcd:?}"
        );
    }
}

#[test]
/// Dynamic update reads, computes, and swaps under the zone change lock. A watch swapping the zone
/// in between would have its change overwritten by the update's result, built from the older zone.
fn source_reload_waits_for_an_in_flight_zone_mutation() {
    let script = Script::giving([tiny_zone("race.test", 1)]);
    let zones = started_with(&Config::default(), [("script", &script)]);
    script.now_gives([tiny_zone("race.test", 20)]);
    let serial = || served(&zones, "race.test").map(|(serial, _)| serial);

    let mut held = zones.ledger.lock_recover();
    let source = held.running().remove(0);
    let reloader = {
        let zones = zones.clone();
        std::thread::spawn(move || source.refresh(&zones))
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        serial(),
        Some(1),
        "감시가 진행 중인 변경 사이에 영역을 바꿨다"
    );
    let updated = tiny_zone("race.test", 2).with_source_name(Arc::from("script"));
    swap_zone(&zones.store, &mut held.journals, updated);
    drop(held);
    reloader.join().unwrap();
    assert_eq!(serial(), Some(20));
}

#[test]
/// The store tells which zones a source gave: one the build read is removed once the source drops
/// it, and another source's zones stay. A zone the source changed under the same serial loses its
/// journal, which ends at the old content.
fn a_source_reload_replaces_only_what_the_source_changed() {
    let unchanged = tiny_zone("kept.test", 1);
    let other = Script::giving([tiny_zone("other.test", 1)]);
    let ours = Script::giving([
        unchanged.clone(),
        tiny_zone("bumped.test", 1),
        tiny_zone("edited.test", 1),
        tiny_zone("gone.test", 1),
    ]);
    let sources = [("other", &other), ("ours", &ours)];
    let zones = quiet(started_with(&Config::default(), sources));
    let journaled = ["kept.test", "bumped.test", "edited.test", "gone.test"];
    for origin in journaled {
        let key = zone_name(origin).canonical_key();
        let mut ledger = zones.ledger.lock_recover();
        ledger.journals.insert(key, Default::default());
    }
    let edited = format!("{}www IN A 192.0.2.2\n", tiny_zone_text("edited.test", 1));
    let read = ZoneStore::from_iter([
        unchanged.clone(),
        tiny_zone("bumped.test", 2),
        onetdns_authority::parse_zone(&edited, "edited.test").unwrap(),
    ]);
    let source = zones.ledger.lock_recover().running().remove(1);

    let (removed, changed) = zones.take_read(&source, &read);
    assert_eq!(removed, [zone_name("gone.test")]);
    assert_eq!(changed, 3);
    let kept: Vec<&str> = journaled
        .into_iter()
        .filter(|origin| {
            let key = zone_name(origin).canonical_key();
            zones.ledger.lock_recover().journals.contains_key(&key)
        })
        .collect();
    assert_eq!(kept, ["kept.test"], "원본이 바꾼 영역의 저널을 남겼습니다");
    assert_eq!(
        zones.notify.queued(),
        [("bumped.test".to_string(), 2)],
        "serial 이 그대로인 영역은 세컨더리가 받아 갈 것이 없습니다"
    );
    let now = zones.store.load_full();
    assert!(
        now.zone_exact(&zone_name("kept.test"))
            .unwrap()
            .same_content(&unchanged),
        "원본이 그대로 준 영역을 갈아 끼웠다"
    );
    assert_eq!(
        served(&zones, "bumped.test"),
        Some((2, Some("ours".to_string())))
    );
    assert!(
        served(&zones, "other.test").is_some(),
        "다른 원본의 영역을 지웠다"
    );

    assert_eq!(zones.take_read(&source, &read), (Vec::new(), 0));
    assert!(
        Arc::ptr_eq(&zones.store.load_full(), &now),
        "같은 원본을 다시 읽었는데 저장소를 바꿨다"
    );
}

/// Serves `origins` from one file each in a zone directory.
fn directory(origins: &[&str]) -> (ScratchDir, Config, ZoneState) {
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

#[test]
/// The zone directory is a source like the others: the watch removes the first zone file deleted
/// after startup, and rereading unchanged files leaves the store as it is.
fn a_zone_dir_watcher_continues_from_the_store_build() {
    let (dir, _, zones) = directory(&["kept.test", "gone.test"]);
    let name = dir_source_name(&dir);

    let built = zones.store.load_full();
    refresh(&zones, &name);
    assert!(
        Arc::ptr_eq(&zones.store.load_full(), &built),
        "바뀌지 않은 파일의 영역을 바꿨다"
    );

    std::fs::remove_file(dir.join("gone.test.zone")).unwrap();
    refresh(&zones, &name);
    assert_eq!(
        served(&zones, "gone.test"),
        None,
        "지운 영역 파일의 영역이 남았다"
    );
    assert!(served(&zones, "kept.test").is_some());
}

#[test]
/// A source opened again under another policy cannot be read just then: what it gave before stays
/// served. One the config no longer names takes its zones along.
fn a_store_build_keeps_the_zones_of_a_source_it_cannot_read() {
    let (dir, mut config, zones) = directory(&["kept.test"]);
    std::fs::remove_dir_all(&*dir).unwrap();
    config.zonemd_check = true;
    applied(&zones, &config).unwrap();
    assert!(
        served(&zones, "kept.test").is_some(),
        "읽지 못한 원본의 영역을 버렸다"
    );
    config.zones_dir = None;
    applied(&zones, &config).unwrap();
    assert_eq!(
        served(&zones, "kept.test"),
        None,
        "설정에서 빠진 원본의 영역을 남겼다"
    );
}

#[test]
/// The watch reads a source without the zone change lock, so a config apply can drop the source
/// while its answer is on the way.
fn a_source_the_config_dropped_changes_nothing_when_it_answers_late() {
    let script = Script::giving([tiny_zone("retired.test", 1)]);
    let cfg = Config::default();
    let zones = started_with(&cfg, [("script", &script)]);
    let retired = zones.ledger.lock_recover().running().remove(0);
    applied(&zones, &cfg).unwrap();
    assert_eq!(served(&zones, "retired.test"), None);

    script.now_gives([tiny_zone("retired.test", 2)]);
    retired.refresh(&zones);
    assert_eq!(
        served(&zones, "retired.test"),
        None,
        "설정에서 빠진 원본의 늦은 응답이 영역을 되살렸습니다"
    );

    // Opened again under the same name, it is another source, and the old answer still counts for
    // nothing.
    let read = read_specs(
        vec![spec("script", "reopened", &script)],
        ZonemdPolicy::of(&cfg),
        &[retired.clone()],
    );
    built_from(&zones, &cfg, &read.unwrap()).unwrap();
    script.now_gives([]);
    retired.refresh(&zones);
    assert_eq!(
        served(&zones, "retired.test").map(|(serial, _)| serial),
        Some(2)
    );
}

#[test]
/// The running source knows what it gave last. Read anew for every rebuild, it would go on
/// comparing with the older answer and miss a change put back in between.
fn a_rebuild_reads_no_running_source() {
    let script = Script::giving([tiny_zone("kept.test", 1), tiny_zone("gone.test", 1)]);
    let cfg = Config::default();
    let zones = started_with(&cfg, [("script", &script)]);
    let running = zones.ledger.lock_recover().running();
    let reload = zones.reload_from_config(
        &Arc::new(SnapshotCell::from_pointee(cfg)),
        &Arc::new(Mutex::new(None)),
    );
    reload(&config_write_lock().lock()).unwrap();
    // A config apply names the sources again, and takes the running one for the same key.
    let cfg = Config::default();
    let named = vec![spec("script", "script", &script)];
    let read = read_specs(named, ZonemdPolicy::of(&cfg), &running).unwrap();
    built_from(&zones, &cfg, &read).unwrap();
    assert_eq!(script.reads.load(Ordering::SeqCst), 1);
    let after = zones.ledger.lock_recover().running();
    assert!(after.len() == 1 && Arc::ptr_eq(&after[0], &running[0]));
    assert!(served(&zones, "gone.test").is_some());

    script.now_gives([tiny_zone("kept.test", 1)]);
    refresh(&zones, "script");
    assert!(served(&zones, "kept.test").is_some());
    assert_eq!(served(&zones, "gone.test"), None);
}

/// `origin` with a ZONEMD record, whose digest matches unless `broken`.
fn digested(origin: &str, serial: u32, broken: bool) -> Zone {
    let text = format!(
        "{}@ IN ZONEMD {serial} 1 1 {}\n",
        tiny_zone_text(origin, serial),
        "00".repeat(48)
    );
    let mut records = onetdns_authority::parse_records(&text, origin)
        .unwrap()
        .into_records();
    if !broken {
        onetdns_dnssec::refresh_zonemd(&mut records);
    }
    Zone::from_records(records).unwrap()
}

#[test]
/// The running source checks by the policy it was opened with, so it cannot go on under another.
fn a_zonemd_policy_change_checks_the_zones_of_every_source_again() {
    let (dir, mut config, _) = directory(&["plain.test"]);
    let broken = format!(
        "{}@ IN ZONEMD 1 1 1 {}\n",
        tiny_zone_text("sealed.test", 1),
        "00".repeat(48)
    );
    std::fs::write(dir.join("sealed.test.zone"), broken).unwrap();
    let zones = started(&config);
    assert!(served(&zones, "sealed.test").is_some());
    config.zonemd_check = true;
    applied(&zones, &config).unwrap();
    assert_eq!(
        (
            served(&zones, "plain.test").is_some(),
            served(&zones, "sealed.test")
        ),
        (true, None)
    );
}

#[test]
/// The zone stays whether the watch reads the broken one or the source is opened again, unless the
/// copy held fails the policy too.
fn a_zone_that_fails_zonemd_leaves_the_copy_held_served() {
    let checked = Config {
        zonemd_check: true,
        ..Config::default()
    };
    let script = Script::giving([
        digested("sealed.test", 1, false),
        tiny_zone("plain.test", 1),
    ]);
    let zones = started_with(&checked, [("script", &script)]);
    let serial = |origin: &str| served(&zones, origin).map(|(serial, _)| serial);
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), Some(1))
    );

    script.now_gives([digested("sealed.test", 2, true), tiny_zone("plain.test", 2)]);
    refresh(&zones, "script");
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), Some(2)),
        "ZONEMD가 맞지 않는 영역이 들고 있던 영역을 밀어냈습니다"
    );

    let reopened = |cfg: &Config, key: &str| {
        let read = read_specs(
            vec![spec("script", key, &script)],
            ZonemdPolicy::of(cfg),
            &[],
        );
        built_from(&zones, cfg, &read.unwrap()).unwrap();
    };
    reopened(&checked, "reopened");
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), Some(2)),
        "원본을 다시 연 재구성이 ZONEMD가 맞지 않는 영역의 이전 사본을 버렸습니다"
    );
    reopened(
        &Config {
            zonemd_reject_absence: true,
            ..checked
        },
        "strict",
    );
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), None),
        "정책이 받지 않는 사본을 계속 내놓았습니다"
    );
}

#[test]
/// Of the sources with a zone of one name the last one's is served, and the next one's once that is
/// gone. The other sources do not change then, so nothing would read them again.
fn a_name_several_sources_give_falls_back_to_the_last_that_still_has_it() {
    let first = Script::giving([tiny_zone("both.test", 1)]);
    let middle = Script::giving([tiny_zone("both.test", 3)]);
    let last = Script::giving([tiny_zone("both.test", 5), tiny_zone("late.test", 5)]);
    let cfg = Config::default();
    let sources = [("first", &first), ("middle", &middle), ("last", &last)];
    let zones = started_with(&cfg, sources);
    let from = |source: &str, serial| Some((serial, Some(source.to_string())));
    assert_eq!(served(&zones, "both.test"), from("last", 5));

    // What waits follows its source without being served.
    first.now_gives([tiny_zone("both.test", 2), tiny_zone("late.test", 2)]);
    let zones = quiet(zones);
    refresh(&zones, "first");
    assert_eq!(served(&zones, "both.test"), from("last", 5));
    assert!(zones.notify.queued().is_empty());

    last.now_gives([]);
    refresh(&zones, "last");
    assert_eq!(
        (served(&zones, "both.test"), served(&zones, "late.test")),
        (from("middle", 3), from("first", 2)),
        "한쪽 원본이 지운 영역을 다른 원본의 것으로 잇지 않았습니다"
    );
    assert_eq!(
        zones.notify.queued(),
        [("both.test".to_string(), 3), ("late.test".to_string(), 2)]
    );
    middle.now_gives([]);
    refresh(&zones, "middle");
    assert_eq!(served(&zones, "both.test"), from("first", 2));

    // The later source gets the name back, and the other one waits again.
    for serial in [6, 7] {
        last.now_gives([tiny_zone("both.test", serial)]);
        refresh(&zones, "last");
        assert_eq!(served(&zones, "both.test"), from("last", serial));
        last.now_gives([]);
        refresh(&zones, "last");
        assert_eq!(served(&zones, "both.test"), from("first", 2));
    }
    last.now_gives([tiny_zone("both.test", 8)]);
    refresh(&zones, "last");
    first.now_gives([]);
    refresh(&zones, "first");
    assert_eq!(
        (served(&zones, "both.test"), served(&zones, "late.test")),
        (from("last", 8), None)
    );
    last.now_gives([]);
    refresh(&zones, "last");
    assert_eq!(served(&zones, "both.test"), None);
}

#[test]
/// A config apply lets go of the ledger between building the zones and serving them. What changed
/// meanwhile is not in the build, whether it is served or waits.
fn a_build_is_out_of_date_once_a_zone_served_or_waiting_changed() {
    let first = Script::giving([tiny_zone("both.test", 1)]);
    let last = Script::giving([tiny_zone("both.test", 5)]);
    let zones = started_with(&Config::default(), [("first", &first), ("last", &last)]);
    let basis = || zones.ledger.lock_recover().basis(zones.store.load_full());
    let built = basis();
    refresh(&zones, "first");
    refresh(&zones, "last");
    assert!(basis() == built, "바뀐 것이 없는데 다시 만들게 합니다");
    first.now_gives([tiny_zone("both.test", 2)]);
    refresh(&zones, "first");
    let waiting = basis();
    assert!(waiting != built, "기다리는 영역의 변경을 놓쳤습니다");
    last.now_gives([tiny_zone("both.test", 6)]);
    refresh(&zones, "last");
    assert!(basis() != waiting, "답하는 영역의 변경을 놓쳤습니다");
}

#[test]
/// A rebuild keeps what waits: the source gave it once and gives it again only when it changes.
fn a_rebuild_keeps_the_zones_that_wait_for_a_name() {
    let first = Script::giving([tiny_zone("both.test", 1)]);
    let last = Script::giving([tiny_zone("both.test", 5)]);
    let cfg = Config::default();
    let zones = started_with(&cfg, [("first", &first), ("last", &last)]);
    let running = zones.ledger.lock_recover().running();
    let first_only = |running: &Arc<RunningSource>| SourceRead::same(running.clone());
    built_from(
        &zones,
        &cfg,
        &running.iter().map(first_only).collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(
        served(&zones, "both.test").map(|(serial, _)| serial),
        Some(5)
    );
    // The config drops the source whose zone is served.
    built_from(&zones, &cfg, &[first_only(&running[0])]).unwrap();
    assert_eq!(
        served(&zones, "both.test"),
        Some((1, Some("first".to_string()))),
        "재구성이 이름을 기다리던 영역을 잃었습니다"
    );
}

#[test]
/// Expiry, a catalog and the management API take zones away too, and the source that also has the
/// name does not change when they do.
fn a_removed_zone_gives_its_name_to_the_source_that_has_it() {
    let script = Script::giving([tiny_zone("both.test", 1)]);
    let zones = serving(
        [tiny_zone("both.test", 9).with_source_name(Arc::from("secondary"))]
            .into_iter()
            .collect(),
        CatalogSerials::beside(None),
    );
    let cfg = Config {
        secondary: vec![onetdns_config::SecondaryZone {
            origin: "both.test".into(),
            file: None,
            primary: Some("192.0.2.53".parse().unwrap()),
            primary_port: None,
            tsig_key: None,
        }],
        ..Config::default()
    };
    let specs = vec![spec("script", "script", &script)];
    let read = read_specs(specs, ZonemdPolicy::of(&cfg), &[]).unwrap();
    built_from(&zones, &cfg, &read).unwrap();
    assert_eq!(
        served(&zones, "both.test"),
        Some((9, Some("secondary".to_string())))
    );
    let zones = quiet(zones);
    remove_zones(
        &zones.store,
        &mut zones.ledger.lock_recover(),
        &zones.notify,
        &[zone_name("both.test")],
    );
    assert_eq!(
        served(&zones, "both.test"),
        Some((1, Some("script".to_string()))),
        "만료된 이름을 그 이름을 가진 원본의 영역으로 잇지 않았습니다"
    );
    assert_eq!(zones.notify.queued(), [("both.test".to_string(), 1)]);
}

#[test]
/// The management API saves to the directory while the watch or a rebuild may be reading it, and an
/// answer from before the save must not undo it.
fn a_directory_read_before_an_edit_does_not_undo_the_edit() {
    let (dir, config, zones) = directory(&["edited.test"]);
    let before = DirZoneSource::new(dir.to_path_buf())
        .poll()
        .unwrap()
        .unwrap();
    let cfg = SnapshotCell::from_pointee(config.clone());
    zones
        .put(&cfg, "new.test", &tiny_zone_text("new.test", 1), true)
        .unwrap();
    zones
        .add_records(&cfg, "edited.test", "www IN A 192.0.2.9")
        .unwrap();
    let now = zones.store.load_full();

    let source = zones.ledger.lock_recover().running().remove(0);
    assert_eq!(zones.take_read(&source, &before), (Vec::new(), 0));
    assert!(Arc::ptr_eq(&zones.store.load_full(), &now));

    let name = Arc::from(dir_source_name(&dir));
    let read = SourceRead {
        running: source,
        given: Given::checked(&before, &name, ZonemdPolicy::of(&config)),
    };
    built_from(&zones, &config, &[read]).unwrap();
    for origin in ["edited.test", "new.test"] {
        assert!(
            zones
                .store
                .load()
                .zone_exact(&zone_name(origin))
                .is_some_and(|zone| zone.same_content(now.zone_exact(&zone_name(origin)).unwrap())),
            "저장하기 전에 읽은 내용으로 {origin} 을 되돌렸습니다"
        );
    }
}
