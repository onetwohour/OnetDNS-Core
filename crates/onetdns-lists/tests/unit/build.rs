use super::*;

use onetdns_config::Rewrite;
use onetdns_core::mac::MacText;
use onetdns_core::test_alloc::room;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{ClientId, ClientInfo, FilterVerdict, Transport};

fn engine_for(config: &Config) -> Result<BlockEngine, String> {
    let dir = ScratchDir::new();
    let store = SourceStore::offline(&dir.join("lists"));
    build_filter(config, &store, room(1 << 30), &|| false).map(|built| built.engine)
}

#[test]
fn a_deferred_change_is_rejected_for_what_a_build_would_reject() {
    assert!(validate_filter_config(&Config::default()).is_ok());

    let unknown_service = Config {
        blocked_services: vec!["no-such-service".to_string()],
        ..Config::default()
    };
    let error = validate_filter_config(&unknown_service).unwrap_err();
    assert!(error.contains("no-such-service"), "{error}");

    let unknown_client_service = Config {
        clients: vec![onetdns_config::ClientConfig {
            name: "kids".to_string(),
            blocked_services: vec!["no-such-client-service".to_string()],
            ..Default::default()
        }],
        ..Config::default()
    };
    let error = validate_filter_config(&unknown_client_service).unwrap_err();
    assert!(error.contains("no-such-client-service"), "{error}");

    let bad_rewrite = Config {
        rewrites: vec![Rewrite {
            domain: "a*b.example".to_string(),
            answer: "192.0.2.1".to_string(),
        }],
        ..Config::default()
    };
    let error = validate_filter_config(&bad_rewrite).unwrap_err();
    assert!(error.contains("rewrites[0].domain"), "{error}");

    let dir = ScratchDir::new();
    let missing_zone = Config {
        rpz_files: vec![dir.join("missing.rpz")],
        ..Config::default()
    };
    let error = validate_filter_config(&missing_zone).unwrap_err();
    assert!(error.contains("missing.rpz"), "{error}");
}

#[test]
fn a_build_applies_the_rules_of_the_config() {
    let config = Config {
        refused_domains: vec!["refused.example".to_string()],
        rewrites: vec![Rewrite {
            domain: "router.example".to_string(),
            answer: "192.0.2.1".to_string(),
        }],
        ..Config::default()
    };
    let engine = engine_for(&config).unwrap();
    let verdict = |name| verdict_for(&engine, name, &from_address("192.0.2.9"));
    let refused = FilterVerdict::Block(onetdns_core::BlockResponse::Refused);
    assert_eq!(verdict("deep.refused.example"), refused);
    let address = onetdns_core::RewriteTarget::ip("192.0.2.1".parse().unwrap());
    assert_eq!(verdict("router.example"), FilterVerdict::Rewrite(address));
}

#[test]
fn invalid_filter_sources_and_services_cannot_fail_open() {
    let dir = ScratchDir::new();
    let missing_list = Config {
        blocklists: vec![dir.join("missing-filter.list")],
        ..Config::default()
    };
    assert!(engine_for(&missing_list).is_err());

    let unknown_service = Config {
        blocked_services: vec!["unknown-service".to_string()],
        ..Config::default()
    };
    assert!(engine_for(&unknown_service).is_err());

    let unknown_client_service = Config {
        clients: vec![onetdns_config::ClientConfig {
            name: "restricted".to_string(),
            blocked_services: vec!["unknown-service".to_string()],
            ..Default::default()
        }],
        ..Config::default()
    };
    assert!(engine_for(&unknown_client_service).is_err());
}

#[test]
fn service_schedule_pauses_only_service_rules() {
    let mut config = Config {
        blocked_services: vec!["youtube".to_string()],
        block_rules: vec!["||kept.example^".to_string()],
        ..Config::default()
    };
    let blocking = engine_for(&config).unwrap().block_count();

    config.service_schedule = paused_all_day();
    assert!(service_blocking_paused(&config, SystemTime::now()));
    let paused = engine_for(&config).unwrap().block_count();
    assert!(paused < blocking, "{paused} < {blocking}");
    assert!(paused >= 1, "사용자 규칙은 남아야 한다");
}

#[test]
fn services_are_paused_only_while_a_window_is_open() {
    let now = SystemTime::now();
    let morning = local_minute_of_week(now) % 1_440 < 720;
    let halves = paused_all_day().into_iter().map(|window| {
        let config = Config {
            service_schedule: vec![window],
            ..Config::default()
        };
        service_blocking_paused(&config, now)
    });
    assert_eq!(halves.collect::<Vec<_>>(), [morning, !morning]);
    assert!(!service_blocking_paused(&Config::default(), now));
}

fn paused_all_day() -> Vec<onetdns_config::ScheduleWindow> {
    ["00:00", "12:00"]
        .iter()
        .zip(["12:00", "00:00"])
        .map(|(start, end)| onetdns_config::ScheduleWindow {
            days: vec!["all".to_string()],
            start: start.to_string(),
            end: end.to_string(),
        })
        .collect()
}

fn from_address(source: &str) -> ClientInfo<'static> {
    ClientInfo {
        source_ip: source.parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    }
}

fn verdict_for(engine: &BlockEngine, name: &str, client: &ClientInfo) -> FilterVerdict {
    let name = onetdns_proto::Name::from_str(name).unwrap();
    engine.verdict(&name, onetdns_proto::RecordType::A, client)
}

#[test]
fn a_client_profile_finds_its_device_by_the_mac_it_names() {
    let mut config = Config::default();
    config.clients.push(onetdns_config::ClientConfig {
        name: "tv".to_string(),
        mac: vec!["AA-BB-CC-DD-EE-0F".to_string()],
        block: vec!["tracker.example".to_string()],
        ..Default::default()
    });
    let engine = engine_for(&config).unwrap();
    let device = |mac: [u8; 6]| ClientInfo {
        client_id: Some(ClientId::Neighbor(MacText::new(mac))),
        ..from_address("192.0.2.1")
    };
    assert!(
        matches!(
            verdict_for(
                &engine,
                "tracker.example",
                &device([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])
            ),
            FilterVerdict::Block(_)
        ),
        "프로필에 적은 MAC 의 장치에는 그 프로필의 규칙이 적용돼야 합니다"
    );
    assert!(
        matches!(
            verdict_for(
                &engine,
                "tracker.example",
                &device([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10])
            ),
            FilterVerdict::Allow
        ),
        "대조군이 무효입니다: 다른 장치에는 프로필의 규칙이 적용되지 않아야 합니다"
    );
}

#[test]
fn a_client_profile_blocks_its_services_unless_service_blocking_is_paused() {
    let mut config = Config::default();
    config.clients.push(onetdns_config::ClientConfig {
        name: "kids".to_string(),
        ids: vec!["192.0.2.1/32".parse().unwrap()],
        blocked_services: vec!["youtube".to_string()],
        ..Default::default()
    });
    let engine = engine_for(&config).unwrap();
    let catalog = onetdns_filter::services::current();
    let name = format!("www.{}", catalog.get("youtube").unwrap().domains[0]);
    let kid = from_address("192.0.2.1");
    assert!(
        matches!(verdict_for(&engine, &name, &kid), FilterVerdict::Block(_)),
        "프로필에 적은 서비스는 그 클라이언트에게 막혀야 합니다: {name}"
    );
    assert!(
        matches!(
            verdict_for(&engine, &name, &from_address("192.0.2.2")),
            FilterVerdict::Allow
        ),
        "대조군이 무효입니다: 다른 클라이언트에게는 막지 않아야 합니다"
    );

    config.service_schedule = paused_all_day();
    let paused = engine_for(&config).unwrap();
    assert!(
        matches!(verdict_for(&paused, &name, &kid), FilterVerdict::Allow),
        "서비스 차단을 멈춘 시간에는 프로필에 적은 서비스도 막지 않아야 합니다"
    );
}

#[test]
fn a_client_profile_reads_its_lists_in_the_rule_spelling() {
    let mut config = Config::default();
    config.clients.push(onetdns_config::ClientConfig {
        name: "kids".to_string(),
        ids: vec!["192.0.2.1/32".parse().unwrap()],
        block: vec!["||tracker.example^".to_string()],
        allow: vec!["@@||ok.tracker.example^".to_string()],
        ..Default::default()
    });
    let engine = engine_for(&config).unwrap();
    let kid = from_address("192.0.2.1");
    assert!(
        matches!(
            verdict_for(&engine, "www.tracker.example", &kid),
            FilterVerdict::Block(_)
        ),
        "||이름^ 으로 적은 차단 항목은 그 이름과 하위 도메인을 막아야 합니다"
    );
    assert!(
        matches!(
            verdict_for(&engine, "ok.tracker.example", &kid),
            FilterVerdict::Allow
        ),
        "@@||이름^ 으로 적은 허용 항목은 차단 항목보다 우선해야 합니다"
    );
    assert!(
        matches!(
            verdict_for(&engine, "www.tracker.example", &from_address("192.0.2.2")),
            FilterVerdict::Allow
        ),
        "대조군이 무효입니다: 다른 클라이언트에게는 막지 않아야 합니다"
    );
}

#[test]
fn of_downloaded_lists_that_do_not_fit_together_the_largest_is_left_out() {
    let dir = ScratchDir::new();
    let [first, large, last] =
        ["first", "large", "last"].map(|name| format!("https://lists.example/{name}.txt"));
    let feed = Source {
        kind: Kind::Rpz,
        url: "https://zones.example/policy.rpz".to_string(),
    };
    let store = SourceStore::offline(&dir.join("lists"));
    store.save(&Source::blocklist(&first), "||first.example^\n");
    let names = (0..5000).map(|i| format!("||large{i}.example^\n"));
    store.save(&Source::blocklist(&large), &names.collect::<String>());
    store.save(&Source::blocklist(&last), "||last.example^\n");
    store.save(&feed, "zone.example CNAME .\n");
    let config = Config {
        blocklist_urls: vec![first, large.clone(), last],
        rpz_urls: vec![feed.url],
        ..Config::default()
    };
    let built = build_filter(&config, &store, room(64 << 10), &|| false).unwrap();
    let client = from_address("192.0.2.1");
    let blocks = |name| {
        matches!(
            verdict_for(&built.engine, name, &client),
            FilterVerdict::Block(_)
        )
    };
    assert!(blocks("first.example") && blocks("last.example") && blocks("zone.example"));
    assert!(!blocks("large0.example"));
    let [(left_out, error)] = built.left_out.as_slice() else {
        panic!("뺀 목록이 하나가 아닙니다: {:?}", built.left_out);
    };
    assert_eq!(*left_out, Source::blocklist(&large));
    assert!(error.contains("memory"), "{error}");
}

#[test]
fn a_downloaded_list_whose_copy_is_damaged_is_left_out() {
    let dir = ScratchDir::new();
    let [kept, damaged] =
        ["kept", "damaged"].map(|name| format!("https://lists.example/{name}.txt"));
    let store = SourceStore::offline(&dir.join("lists"));
    store.save(&Source::blocklist(&damaged), "||damaged.example^\n");
    for copy in std::fs::read_dir(dir.join("lists")).unwrap() {
        let path = copy.unwrap().path();
        let text = [std::fs::read(&path).unwrap(), vec![0xff]].concat();
        std::fs::write(&path, text).unwrap();
    }
    store.save(&Source::blocklist(&kept), "||kept.example^\n");
    let config = Config {
        blocklist_urls: vec![damaged.clone(), kept],
        ..Config::default()
    };
    let built = build_filter(&config, &store, room(1 << 30), &|| false).unwrap();
    let client = from_address("192.0.2.1");
    let verdict = verdict_for(&built.engine, "kept.example", &client);
    assert!(matches!(verdict, FilterVerdict::Block(_)));
    let left_out: Vec<_> = built.left_out.iter().map(|(source, _)| source).collect();
    assert_eq!(left_out, [&Source::blocklist(&damaged)]);
}

#[test]
fn lists_take_only_the_room_that_the_config_leaves() {
    let dir = ScratchDir::new();
    let url = "https://lists.example/list.txt".to_string();
    let store = SourceStore::offline(&dir.join("lists"));
    store.save(&Source::blocklist(&url), "||listed.example^\n");
    let names = || (0..5000).map(|n| format!("www{n}.own.example"));
    let listed = Config {
        blocklist_urls: vec![url],
        ..Config::default()
    };
    let refusing = Config {
        refused_domains: names().collect(),
        ..listed.clone()
    };
    let client = onetdns_config::ClientConfig {
        name: "kids".to_string(),
        block: names().collect(),
        ..Default::default()
    };
    let limiting = Config {
        clients: vec![client],
        ..listed.clone()
    };
    let build = |config: &Config, bytes| build_filter(config, &store, room(bytes), &|| false);
    let paid = |config: &Config| build(config, 1 << 30).unwrap().engine.paid();
    assert!(paid(&listed) < 1 << 10);
    for config in [&refusing, &limiting] {
        let alone = Config {
            blocklist_urls: vec![],
            ..config.clone()
        };
        let built = build(config, paid(&alone)).unwrap();
        assert_eq!(
            (built.left_out.len(), built.engine.paid()),
            (1, paid(&alone))
        );
        assert!(build(config, paid(&alone) - 1).is_err());
        assert!(build(config, 1 << 20).unwrap().left_out.is_empty());
    }
}

#[test]
fn an_rpz_file_ranks_before_a_downloaded_zone() {
    let dir = ScratchDir::new();
    let file = dir.join("rpz-order.rpz");
    std::fs::write(&file, "kept.test CNAME rpz-passthru.\n").unwrap();
    let feed = sources::Source {
        kind: Kind::Rpz,
        url: "https://zones.example/policy.rpz".to_string(),
    };
    let config = Config {
        rpz_files: vec![file],
        rpz_urls: vec![feed.url.clone()],
        ..Config::default()
    };
    let store = SourceStore::offline(&dir.join("lists"));
    store.save(&feed, "kept.test CNAME .\nfetched.test CNAME .\n");
    let built = build_filter(&config, &store, room(1 << 30), &|| false);
    let engine = built.unwrap().engine;
    let client = from_address("192.0.2.1");
    assert!(
        matches!(
            verdict_for(&engine, "kept.test", &client),
            FilterVerdict::Allow
        ),
        "설정 파일의 RPZ 영역이 받아 온 영역보다 앞서야 합니다"
    );
    assert!(
        matches!(
            verdict_for(&engine, "fetched.test", &client),
            FilterVerdict::Block(_)
        ),
        "대조군이 무효입니다: 받아 온 영역을 읽지 않았습니다"
    );
}
