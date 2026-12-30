use super::*;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{ClientInfo, FilterEngine, FilterVerdict, Transport};

use crate::filters::sources::Source;

const URL: &str = "https://lists.example/ads.txt";

/// The state a server with this config file starts with; no list server can be reached.
fn started(dir: &ScratchDir, config: &str) -> (FilterState, ServiceCleanup) {
    let cfg = Config::from_toml_str(config).unwrap();
    let runtime_cfg = Arc::new(SnapshotCell::from_pointee(cfg));
    let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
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
/// A list server decides what is in the copy, so a bad one must not keep DNS from starting.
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
    let mut built = build_filter(&Config::default(), &state.sources, &|| false).unwrap();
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
fn the_refresh_job_fetches_a_list_added_to_the_running_config() {
    let dir = ScratchDir::new();
    let (filters, cleanup) = started(&dir, "");
    let source = Source::blocklist(URL);
    let stop = Arc::<Signal>::default();
    let with_list = Config::from_toml_str(&format!("blocklist_urls = [\"{URL}\"]\n"));
    filters.runtime_cfg.store(Arc::new(with_list.unwrap()));
    let job = filters.spawn_refresh(&stop).unwrap();
    crate::testing::wait_until(
        "추가한 목록을 받으려고 하지 않았습니다",
        || filters.sources.status(&source).error.is_some(),
    );
    stop.raise();
    job.join().unwrap();
    cleanup.shutdown_and_join();
}
