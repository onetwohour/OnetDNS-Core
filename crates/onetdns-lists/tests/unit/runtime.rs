use super::*;

use onetdns_core::test_process::{in_child, run_alone};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{ClientInfo, FilterVerdict, Transport};

use crate::sources::Source;

const URL: &str = "https://lists.example/ads.txt";

fn started(dir: &ScratchDir, config: &str) -> (FilterState, ServiceCleanup) {
    started_with(dir, config, Arc::new(|_, _| Ok(Vec::new())))
}

fn started_with(
    dir: &ScratchDir,
    config: &str,
    resolver: onetdns_http::HostResolver,
) -> (FilterState, ServiceCleanup) {
    let cfg = Config::from_toml_str(config).unwrap();
    let runtime_cfg = Arc::new(SnapshotCell::from_pointee(cfg));
    let shutdown = Arc::<Signal>::default();
    let cleanup = ServiceCleanup::new(shutdown.clone());
    let path = dir.join("OnetDNS.toml");
    let state =
        FilterState::start(&runtime_cfg, Some(&path), &resolver, &shutdown, &cleanup).unwrap();
    (state, cleanup)
}

fn blocks(state: &FilterState, name: &str) -> bool {
    let client = ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    let name = onetdns_proto::Name::from_str(name).unwrap();
    let verdict = state
        .filter
        .load()
        .verdict(&name, onetdns_proto::RecordType::A, &client);
    matches!(verdict, FilterVerdict::Block(_))
}

#[test]
fn a_filter_is_replaced_within_what_the_zones_leave() {
    if !in_child() {
        return run_alone("runtime::tests::a_filter_is_replaced_within_what_the_zones_leave");
    }
    let dir = ScratchDir::new();
    let (state, cleanup) = started(&dir, "refused_domains = [\"own.example\"]\n");
    let paid = state.filter.load().paid();
    let settings = memory::settings();
    assert_eq!(settings.used(), paid);

    let zones = onetdns_authority::budget::share();
    let rebuild = || state.build(&state.runtime_cfg.load(), &|| false);
    assert!(zones.resize(0, settings.unused() - paid));
    assert_eq!(rebuild().unwrap().engine.paid(), paid);
    assert!(zones.resize(zones.held(), zones.held() + 1));
    assert!(rebuild().is_err());
    cleanup.shutdown_and_join();
}

#[test]
fn the_server_starts_without_a_list_whose_copy_is_unusable() {
    let dir = ScratchDir::new();
    let config = format!("blocklist_urls = [\"{URL}\"]\nblock_rules = [\"||own.example^\"]\n");
    let lists = blocklist_cache_dir(Some(&dir.join("OnetDNS.toml"))).unwrap();
    SourceStore::offline(&lists).save(&Source::blocklist(URL), "||listed.example^\n");
    let (state, cleanup) = started(&dir, &config);
    assert!(blocks(&state, "listed.example"));
    cleanup.shutdown_and_join();

    for entry in std::fs::read_dir(&lists).unwrap().flatten() {
        if entry.path().extension().is_some_and(|name| name == "list") {
            let mut text = std::fs::read(entry.path()).unwrap();
            text.push(0xff);
            std::fs::write(entry.path(), text).unwrap();
        }
    }
    let (state, cleanup) = started(&dir, &config);
    assert!(blocks(&state, "own.example"));
    assert!(!blocks(&state, "listed.example"));
    cleanup.shutdown_and_join();
}

#[test]
fn the_status_of_a_list_follows_the_engine_in_use() {
    let dir = ScratchDir::new();
    let (state, cleanup) = started(&dir, "");
    let source = Source::blocklist(URL);
    let mut built = state.build(&Config::default(), &|| false).unwrap();
    built.left_out.push((source.clone(), "no room".to_string()));
    state.install(built);
    let status = state.sources.status(&source);
    assert_eq!(status.left_out.as_deref(), Some("no room"));
    cleanup.shutdown_and_join();
}

#[test]
fn a_schedule_that_turned_since_the_build_is_noticed_until_a_build_follows_it() {
    let dir = ScratchDir::new();
    let (state, cleanup) = started(&dir, "blocked_services = [\"youtube\"]\n");
    assert!(!state.behind_schedule());
    let paused = Config::from_toml_str(
        "blocked_services = [\"youtube\"]\n\
         [[service_schedule]]\ndays = [\"all\"]\nstart = \"00:00\"\nend = \"12:00\"\n\
         [[service_schedule]]\ndays = [\"all\"]\nstart = \"12:00\"\nend = \"00:00\"\n",
    )
    .unwrap();
    state.runtime_cfg.store(Arc::new(paused));
    assert!(state.behind_schedule());
    state.rebuild().unwrap();
    assert!(!state.behind_schedule());
    cleanup.shutdown_and_join();
}

#[test]
fn a_refresh_started_outside_the_jobs_stops_with_them() {
    let dir = ScratchDir::new();
    let (filters, cleanup) = started(&dir, "");
    let stop = Arc::<Signal>::default();
    let job = filters.spawn_refresh(&stop).unwrap();
    assert!(
        Arc::ptr_eq(&filters.refresh_stop(), &stop),
        "관리 API 가 시작한 목록 갱신이 지금 도는 작업과 함께 멈추지 않습니다"
    );
    stop.raise();
    job.join().unwrap();
    cleanup.shutdown_and_join();
}

#[test]
fn a_server_that_does_not_answer_holds_back_no_other_list() {
    const LISTS: [&str; 2] = [
        "https://slow.example/ads.txt",
        "https://quick.example/ads.txt",
    ];
    let dir = ScratchDir::new();
    let release = Arc::<Signal>::default();
    let held = release.clone();
    let config = format!("blocklist_urls = {LISTS:?}\nlist_refresh_secs = 5\n");
    let (filters, cleanup) = started_with(
        &dir,
        &config,
        Arc::new(move |host, within| {
            assert!(within <= Duration::from_secs(5));
            if host == "slow.example" {
                onetdns_core::signal::wait_any(&[&held]);
            }
            Err("no such host".to_string())
        }),
    );
    let [slow, quick] = LISTS.map(Source::blocklist);
    let failed = |source: &Source| filters.sources.status(source).error.is_some();
    let stop = Arc::<Signal>::default();
    let job = filters.spawn_refresh(&stop).unwrap();
    onetdns_core::test_time::wait_until("다른 목록을 받으려고 하지 않았습니다", || failed(&quick));
    assert!(!failed(&slow));
    release.raise();
    onetdns_core::test_time::wait_until("기다리던 목록이 끝나지 않았습니다", || {
        failed(&slow)
    });
    stop.raise();
    job.join().unwrap();

    let claims = [&slow, &quick].map(|source| filters.sources.claim(source).unwrap());
    let error = filters.refresh(claims.into()).unwrap_err();
    assert!(error.ends_with("2/2"), "{error}");
    let claim = filters.sources.claim(&quick).unwrap();
    let error = filters.refresh(vec![claim]).unwrap_err();
    assert!(!error.ends_with("1/1"), "{error}");
    cleanup.shutdown_and_join();
}

#[test]
fn rules_that_came_are_applied_while_another_list_is_awaited() {
    let dir = ScratchDir::new();
    let (filters, cleanup) = started(&dir, "");
    let filters = FilterState {
        deferred_rebuild: Arc::default(),
        ..filters
    };
    let (done, results) = std::sync::mpsc::channel();
    let collecting = {
        let filters = filters.clone();
        std::thread::spawn(move || filters.collect(&results))
    };
    done.send(Ok(true)).unwrap();
    onetdns_core::test_time::wait_until("받은 규칙을 적용하지 않았습니다", || {
        let status = filters.deferred_rebuild.status_json();
        status.contains("\"pending\":true")
    });
    drop(done);
    assert_eq!(collecting.join().unwrap(), [Ok(true)]);
    cleanup.shutdown_and_join();
}

#[test]
fn the_refresh_job_fetches_a_list_added_to_the_running_config() {
    let dir = ScratchDir::new();
    let (filters, cleanup) = started(&dir, "");
    let source = Source::blocklist(URL);
    let stop = Arc::<Signal>::default();
    let with_list = Config::from_toml_str(&format!("blocklist_urls = [\"{URL}\"]\n"));
    filters.runtime_cfg.store(Arc::new(with_list.unwrap()));
    let job = filters.spawn_refresh(&stop).unwrap();
    onetdns_core::test_time::wait_until(
        "추가한 목록을 받으려고 하지 않았습니다",
        || filters.sources.status(&source).error.is_some(),
    );
    stop.raise();
    job.join().unwrap();
    cleanup.shutdown_and_join();
}
