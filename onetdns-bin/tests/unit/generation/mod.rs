mod answering;

use super::*;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use onetdns_core::test_process::{in_child, run_alone};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::free_addr;
use onetdns_core::test_time::WAIT;
use onetdns_core::upstream::IdleSockets;
use onetdns_core::MutexExt;

use super::testing::{control_request, QueryHandler, Running};
use crate::apply::{StartFailure, StartFailureSlot};
use crate::config::ConfigTextSlot;

fn run_generations_over(
    asked: &str,
    last: Option<&str>,
    failed: &StartFailureSlot,
    dashboard: &ControlListeners,
    mut serve: impl FnMut(u16, Option<StartFile>) -> BoxResult<bool>,
) -> BoxResult<()> {
    let dir = ScratchDir::new();
    let path = dir.join("OnetDNS.toml");
    std::fs::write(&path, asked).unwrap();
    let applied: ConfigTextSlot = Arc::new(Mutex::new(last.map(Into::into)));
    let result = run_generations(Some(&path), &applied, failed, dashboard, |cfg, file| {
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            asked,
            "파일을 덮어썼습니다"
        );
        serve(cfg.listen[0].port(), file)
    });
    result
}

const ASKED: &str = "listen = [\"127.0.0.1:1\"]\n";
const LAST: &str = "listen = [\"127.0.0.1:2\"]\n";

#[test]
fn a_config_that_cannot_start_stays_in_the_file_while_the_last_one_runs() {
    let failed = StartFailureSlot::default();
    let mut started = Vec::new();
    run_generations_over(
        ASKED,
        Some(LAST),
        &failed,
        &ControlListeners::default(),
        |port, file| {
            let file = file.expect("파일 텍스트를 넘겨야 합니다");
            assert_eq!(
                file.text.as_str(),
                ASKED,
                "바뀐 파일을 알아챌 기준이 틀렸습니다"
            );
            started.push((port, file.runs));
            match started.len() {
                1 | 3 => Err("could not bind".into()),
                2 => Ok(true),
                _ => Ok(false),
            }
        },
    )
    .unwrap();
    assert_eq!(started, [(1, true), (2, false), (1, true), (2, false)]);
    let failure = failed.lock_recover();
    let failure = failure
        .as_ref()
        .expect("시작하지 못한 까닭을 남겨야 합니다");
    assert_eq!(
        (failure.text.as_str(), failure.error.as_str()),
        (ASKED, "could not bind")
    );
}

#[test]
fn a_config_that_does_not_parse_also_falls_back() {
    let broken = "listen = [\n";
    let failed: StartFailureSlot = Arc::new(Mutex::new(Some(StartFailure {
        text: ASKED.into(),
        error: "an earlier failure".to_string(),
    })));
    let mut started = Vec::new();
    run_generations_over(
        broken,
        Some(LAST),
        &failed,
        &ControlListeners::default(),
        |port, file| {
            let file = file.expect("파일 텍스트를 넘겨야 합니다");
            started.push((port, file.text.as_str().to_string(), file.runs));
            Ok(false)
        },
    )
    .unwrap();
    assert_eq!(started, [(2, broken.to_string(), false)]);
    assert!(failed.lock_recover().is_none());
}

#[test]
fn the_loop_gives_up_when_nothing_else_can_start() {
    for (last, attempts, error) in [
        (None, 1, "could not bind 1"),
        (Some(ASKED), 1, "could not bind 1"),
        (
            Some(LAST),
            2,
            "new configuration error=could not bind 1; recovery configuration error=could not bind 2",
        ),
    ] {
        let mut calls = 0;
        let result = run_generations_over(
            ASKED,
            last,
            &StartFailureSlot::default(),
            &ControlListeners::default(),
            |port, _| {
                calls += 1;
                Err(format!("could not bind {port}").into())
            },
        );
        let message = result.expect_err("멈춰야 합니다").to_string();
        assert_eq!(calls, attempts, "{last:?}");
        assert!(message.ends_with(error), "{message}");
    }
}

#[test]
fn the_loop_closes_idle_upstream_sockets_when_no_generation_follows() {
    static IDLE: AtomicUsize = AtomicUsize::new(2);
    static SOCKETS: IdleSockets = IdleSockets::new(|| {
        let one_less = |idle: usize| idle.checked_sub(1);
        let order = Ordering::Relaxed;
        IDLE.fetch_update(order, order, one_less).is_ok()
    });
    if !in_child() {
        return run_alone(
            "generation::tests::the_loop_closes_idle_upstream_sockets_when_no_generation_follows",
        );
    }
    SOCKETS.close_on_shortage();
    let mut idle = Vec::new();
    run_generations_over(
        ASKED,
        None,
        &StartFailureSlot::default(),
        &ControlListeners::default(),
        |_, _| {
            idle.push(IDLE.load(Ordering::Relaxed));
            Ok(idle.len() < 2)
        },
    )
    .unwrap();
    assert_eq!(idle, [2, 2], "다음 세대가 쓸 소켓을 닫았습니다");
    assert_eq!(IDLE.load(Ordering::Relaxed), 0);
}

#[test]
fn the_loop_closes_the_dashboard_when_no_generation_follows_a_reload() {
    let control = free_addr();
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{}\"]\nworkers = 1\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://192.0.2.1:53\"]\ncontrol_listen = \"{control}\"\n\
         control_token = \"hot-apply-test-token-0123456789\"\n",
        free_addr()
    );
    std::fs::write(&path, &text).unwrap();
    let shared = ServeShared::default();
    let stop = Arc::<Signal>::default();
    let mut calls = 0;
    let result = run_generations(
        None,
        &ConfigTextSlot::default(),
        &StartFailureSlot::default(),
        &shared.control,
        |_, _| {
            calls += 1;
            if calls == 2 {
                let auth = control_request(control, "GET", "/v1/auth", "");
                assert!(auth.starts_with("HTTP/1.1 200"), "{auth}");
                return Err("could not bind".into());
            }
            let stop_late = stop.clone();
            let restart = move || {
                std::thread::spawn(move || {
                    std::thread::spawn(move || {
                        let restarting = "run_as_user = \"nobody\"\n";
                        control_request(control, "POST", "/v1/config/apply", restarting)
                    });
                    std::thread::sleep(WAIT);
                    stop_late.raise();
                });
            };
            serve(
                Config::from_toml_str(&text).unwrap(),
                None,
                Some(path.clone()),
                shared.clone(),
                Some(stop.clone()),
                Some(Box::new(restart)),
            )
        },
    );
    result.expect_err("다음 세대가 시작하지 못했는데 루프가 끝나지 않음");
    assert!(
        std::net::TcpStream::connect(control).is_err(),
        "다음 세대 없이 끝났는데 남은 대시보드를 닫지 않음"
    );
}

#[test]
fn a_generation_records_only_the_text_it_runs() {
    let dns = free_addr();
    let last = format!(
        "listen = [\"{dns}\"]\ndo_tcp = false\nworkers = 1\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://192.0.2.1:53\"]\n"
    );
    let asked = format!("{last}min_ttl = 5\n");
    for (runs, recorded) in [(false, &last), (true, &asked)] {
        let shared = ServeShared::default();
        *shared.applied_config_text.lock_recover() = Some(last.as_str().into());
        *shared.start_failure.lock_recover() = Some(StartFailure {
            text: asked.as_str().into(),
            error: "could not bind".to_string(),
        });
        let file = StartFile {
            text: asked.as_str().into(),
            runs,
        };
        let cfg = Config::from_toml_str(&last).unwrap();
        let server = Running::serving(cfg, Some(file), None, shared.clone());
        let applied = shared.applied_config_text.lock_recover().clone();
        let failure_kept = shared.start_failure.lock_recover().is_some();
        server.stop().unwrap();
        assert_eq!(applied.as_deref(), Some(recorded.as_str()), "runs={runs}");
        assert_eq!(failure_kept, !runs, "runs={runs}");
    }
}

#[test]
fn partial_listener_failure_releases_previously_bound_port() {
    let first_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let first_addr = first_probe.local_addr().unwrap();
    drop(first_probe);

    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    let mut cfg = Config::default();
    cfg.listen = vec![first_addr, occupied_addr];
    cfg.do_udp = false;
    cfg.do_tcp = true;
    cfg.workers = 1;

    let result = serve(cfg, None, None, Default::default(), None, None);
    assert!(result.is_err(), "second occupied listener must fail");
    let rebound = std::net::TcpListener::bind(first_addr)
        .expect("first listener must be released after partial startup failure");
    drop(rebound);
    drop(occupied);
}

#[test]
fn local_zones_answer_opportunistic_dot_and_doq() {
    use onetdns_forward::{ConnectionExchange, EncryptedRoute, Encryption};
    use onetdns_proto::{Message, Name, RData, RecordType};

    let dir = ScratchDir::new();
    let zone_file = dir.join("adot.test.zone");
    std::fs::write(
        &zone_file,
        "@ 300 IN SOA ns admin 1 7200 3600 1209600 3600\n\
             @ 300 IN NS ns\n\
             ns 300 IN A 192.0.2.53\n\
             www 300 IN A 192.0.2.10\n",
    )
    .unwrap();

    let dot = free_addr();
    let doq = free_addr();
    let mut cfg = Config::default();
    cfg.listen = vec![free_addr()];
    cfg.listen_dot = vec![dot];
    cfg.listen_doq = vec![doq];
    cfg.tls_self_signed_host = Some("localhost".to_string());
    cfg.upstream_urls = vec!["udp://192.0.2.1:53".to_string()];
    cfg.release_check = false;
    cfg.zones = vec![onetdns_config::ZoneConfig {
        origin: "adot.test".to_string(),
        file: Some(zone_file),
        ..Default::default()
    }];
    cfg.workers = 1;
    let generation = Running::serving(cfg, None, None, ServeShared::default());

    let query = Message::query(
        0x5353,
        Name::from_str("www.adot.test").unwrap(),
        RecordType::A,
    );
    for (endpoint, encryption) in [(dot, Encryption::Dot), (doq, Encryption::Doq)] {
        let route = EncryptedRoute {
            endpoint,
            encryption,
        };
        let response =
            ConnectionExchange::encrypted(route, &query, Duration::from_secs(5), Instant::now())
                .and_then(|exchange| exchange.run(&query))
                .unwrap_or_else(|error| panic!("{encryption:?}: {error:?}"));
        assert!(response.header.authoritative, "{encryption:?}");
        let padded = response.edns.as_ref().is_some_and(|edns| edns.pad_to > 0);
        assert!(padded, "{encryption:?}");
        assert_eq!(
            response.answers.first().map(|record| &record.rdata),
            Some(&RData::A("192.0.2.10".parse().unwrap())),
            "{encryption:?}"
        );
    }

    generation.stop().unwrap();
}

#[test]
fn occupied_control_listener_fails_before_readiness() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    let mut cfg = Config::default();
    cfg.control_listen = Some(occupied_addr);
    cfg.listen = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.workers = 1;

    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ready_callback = ready.clone();
    let result = serve(
        cfg,
        None,
        None,
        Default::default(),
        None,
        Some(Box::new(move || {
            ready_callback.store(true, std::sync::atomic::Ordering::SeqCst);
        })),
    );
    assert!(result.is_err());
    assert!(!ready.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn occupied_enabled_tftp_listener_fails_before_readiness() {
    let occupied = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let root = ScratchDir::new();

    let mut cfg = Config::default();
    cfg.tftp_enable = true;
    cfg.tftp_root = Some(root.display().to_string());
    cfg.tftp_listen = occupied_addr;
    cfg.listen = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.workers = 1;

    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ready_callback = ready.clone();
    let result = serve(
        cfg,
        None,
        None,
        Default::default(),
        None,
        Some(Box::new(move || {
            ready_callback.store(true, std::sync::atomic::Ordering::SeqCst);
        })),
    );
    assert!(result.is_err());
    assert!(!ready.load(std::sync::atomic::Ordering::SeqCst));
    drop(occupied);
}

#[cfg(target_os = "linux")]
#[test]
fn every_generation_fails_when_privileges_cannot_be_dropped() {
    for generation in 1..=2 {
        let mut cfg = Config::default();
        cfg.listen = vec![free_addr()];
        cfg.do_tcp = false;
        cfg.workers = 1;
        cfg.run_as_user = Some("onetdns-missing-test-user".into());

        let stop = Arc::<Signal>::default();
        let ready_stop = stop.clone();
        let result = serve(
            cfg,
            None,
            None,
            Default::default(),
            Some(stop),
            Some(Box::new(move || ready_stop.raise())),
        );
        let error = match result {
            Ok(_) => panic!("{generation}번째 세대가 권한을 내려놓지 않은 채 준비를 마쳤다"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("privileges could not be dropped"),
            "{generation}번째 세대가 권한과 무관한 이유로 실패했다: {error}"
        );
    }
}

fn zone_entry(dir: &ScratchDir, origin: &str) -> String {
    let file = dir.join(format!("{origin}.zone"));
    let text = format!(
        "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
    );
    std::fs::write(&file, text).unwrap();
    format!(
        "[[zones]]\norigin = \"{origin}\"\nfile = \"{}\"\n",
        file.display().to_string().replace('\\', "/")
    )
}

#[test]
fn failed_hot_apply_leaves_the_running_configuration_alone() {
    let dns = free_addr();
    let control = free_addr();
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();

    let server = Running::serving(
        cfg,
        Some(StartFile {
            text: text.into(),
            runs: true,
        }),
        Some(path.clone()),
        ServeShared::default(),
    );
    let before = std::fs::read_to_string(&path).unwrap();

    let zone = root.join("broken.zone");
    std::fs::write(&zone, "this is not a zone file\n").unwrap();
    let snippet = format!(
        "block_rules = [\"||blocked.test^\"]\n\
             [[zones]]\norigin = \"broken.test\"\nfile = \"{}\"\n",
        zone.display().to_string().replace('\\', "/")
    );
    let applied = control_request(control, "POST", "/v1/config/apply", &snippet);
    assert!(!applied.starts_with("HTTP/1.1 200"), "{applied}");
    assert!(
        applied.contains("Could not parse DNS zone file"),
        "{applied}"
    );

    let explained = control_request(
        control,
        "POST",
        "/v1/explain",
        "{\"qname\":\"blocked.test\"}",
    );
    assert!(explained.starts_with("HTTP/1.1 200"), "{explained}");
    assert!(!explained.contains("\"filter\":\"block"), "{explained}");
    let effective = control_request(control, "GET", "/v1/config/effective", "");
    assert!(!effective.contains("blocked.test"), "{effective}");
    assert!(!effective.contains("broken.test"), "{effective}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

    server.stop().unwrap();
}

#[test]
fn a_port_moves_between_the_dashboard_and_dns_in_one_hot_apply() {
    let answer = std::net::Ipv4Addr::new(192, 0, 2, 9);
    let upstream = onetdns_core::test_sockets::upstream_answering(answer);
    let (dns, first, second) = (free_addr(), free_addr(), free_addr());
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{dns}\"]\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://{upstream}\"]\n\
             control_listen = \"{first}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
    );
    std::fs::write(&path, &text).unwrap();
    let server = Running::serving(
        Config::from_toml_str(&text).unwrap(),
        Some(StartFile {
            text: text.into(),
            runs: true,
        }),
        Some(path),
        ServeShared::default(),
    );

    let taken = format!("listen = [\"{dns}\", \"{first}\"]\ncontrol_listen = \"{second}\"\n");
    let applied = control_request(first, "POST", "/v1/config/apply", &taken);
    assert!(applied.starts_with("HTTP/1.1 200"), "{applied}");
    assert_eq!(crate::testing::ask_tcp(first, 1, "moved.test"), Ok(answer));

    let given_back = format!("listen = [\"{dns}\"]\ncontrol_listen = \"{first}\"\n");
    let applied = control_request(second, "POST", "/v1/config/apply", &given_back);
    assert!(applied.starts_with("HTTP/1.1 200"), "{applied}");
    let auth = control_request(first, "GET", "/v1/auth", "");
    assert!(auth.starts_with("HTTP/1.1 200"), "{auth}");

    let traded = format!("listen = [\"{first}\"]\ncontrol_listen = \"{dns}\"\n");
    let applied = control_request(first, "POST", "/v1/config/apply", &traded);
    assert!(
        applied.starts_with("HTTP/1.1 200"),
        "관리 서버와 DNS 가 포트를 맞바꾸지 못했습니다: {applied}"
    );
    assert_eq!(crate::testing::ask_tcp(first, 2, "traded.test"), Ok(answer));
    let auth = control_request(dns, "GET", "/v1/auth", "");
    assert!(auth.starts_with("HTTP/1.1 200"), "{auth}");

    server.stop().unwrap();
}

#[test]
fn a_flush_clears_the_caches_of_client_routes() {
    let answer = std::net::Ipv4Addr::new(192, 0, 2, 10);
    let upstream = onetdns_core::test_sockets::upstream_answering(answer);
    let (dns, control) = (free_addr(), free_addr());
    let text = format!(
        "listen = [\"{dns}\"]\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://{upstream}\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n\
             [[clients]]\n\
             name = \"routed\"\n\
             ids = [\"127.0.0.1\"]\n\
             upstreams = [\"udp://{upstream}\"]\n"
    );
    let server = Running::serving(
        Config::from_toml_str(&text).unwrap(),
        None,
        None,
        ServeShared::default(),
    );
    assert_eq!(crate::testing::ask_tcp(dns, 1, "routed.test"), Ok(answer));
    let flushed = control_request(control, "POST", "/v1/cache/flush", "");
    assert!(
        flushed.ends_with("{\"flushed\":1}"),
        "라우트 캐시를 비우지 않았습니다: {flushed}"
    );
    server.stop().unwrap();
}

#[test]
fn a_generation_that_ends_frees_what_it_built() {
    let mut cfg = Config::default();
    cfg.control_listen = Some(free_addr());
    cfg.listen = vec![free_addr()];
    cfg.workers = 1;
    let shared = ServeShared::default();
    let server = Running::serving(cfg, None, None, shared.clone());
    let built = {
        let metrics = shared.metrics.lock_recover();
        Arc::downgrade(metrics.as_ref().expect("통계를 열어야 합니다").0.metrics())
    };
    server.stop().unwrap();
    drop(shared);
    onetdns_core::test_time::wait_until(
        "끝난 세대가 만든 상태는 남지 않아야 합니다",
        || built.strong_count() == 0,
    );
}

#[test]
fn the_audit_log_survives_a_restart() {
    let dir = ScratchDir::new();
    let path = dir.join("OnetDNS.toml");
    let control = free_addr();
    let text = format!(
        "listen = [\"{}\"]\nworkers = 1\ncontrol_listen = \"{control}\"\n\
         control_token = \"hot-apply-test-token-0123456789\"\n",
        free_addr()
    );
    std::fs::write(&path, &text).unwrap();
    let start = || {
        let cfg = Config::from_toml_str(&text).unwrap();
        Running::serving(cfg, None, Some(path.clone()), ServeShared::default())
    };

    let first = start();
    let refused = control_request(control, "POST", "/v1/config/apply", "no_such_key = 1\n");
    assert!(!refused.starts_with("HTTP/1.1 200"), "{refused}");
    first.stop().unwrap();

    let second = start();
    let audit = control_request(control, "GET", "/v1/audit", "");
    second.stop().unwrap();
    assert!(
        audit.contains("\"path\":\"/v1/config/apply\""),
        "다시 시작한 뒤에도 그 전의 변경 요청이 감사 로그에 남아야 합니다: {audit}"
    );
}

#[test]
fn a_change_that_restarts_into_a_broken_zone_file_is_refused() {
    let dns = free_addr();
    let control = free_addr();
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();
    let server = Running::serving(cfg, None, Some(path.clone()), ServeShared::default());
    let before = std::fs::read_to_string(&path).unwrap();

    let snippet = format!(
        "run_as_user = \"nobody\"\n{}",
        zone_entry(&root, "torn.test")
    );
    let file = root.join("torn.test.zone");
    let whole = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, &whole[..whole.len() / 2]).unwrap();
    for request in ["/v1/config/validate", "/v1/config/apply"] {
        let refused = control_request(control, "POST", request, &snippet);
        assert!(refused.starts_with("HTTP/1.1 4"), "{request}: {refused}");
        assert!(
            refused.contains("Could not parse DNS zone file"),
            "{request}: {refused}"
        );
    }
    assert!(!server.is_finished());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

    std::fs::write(&file, whole).unwrap();
    let applied = control_request(control, "POST", "/v1/config/apply", &snippet);
    assert!(
        applied.contains("\"mode\":\"service_restart\""),
        "{applied}"
    );
    assert!(server.join().unwrap(), "재시작을 요청하지 않았습니다");
}

#[test]
fn failed_hot_apply_effect_undoes_the_effects_that_already_ran() {
    let dns = free_addr();
    let added = free_addr();
    let control = free_addr();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             block_rules = [\"||old.test^\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();

    let server = Running::serving(
        cfg,
        Some(StartFile {
            text: text.into(),
            runs: true,
        }),
        Some(path.clone()),
        ServeShared::default(),
    );
    let before = std::fs::read_to_string(&path).unwrap();

    let snippet = format!(
        "listen = [\"{dns}\", \"{added}\"]\n\
             block_rules = [\"||old.test^\", \"||new.test^\"]\n\
             control_listen = \"{occupied_addr}\"\n"
    );
    let applied = control_request(control, "POST", "/v1/config/apply", &snippet);
    assert!(!applied.starts_with("HTTP/1.1 200"), "{applied}");
    assert!(
        applied.contains("Could not open the dashboard listening address"),
        "{applied}"
    );
    assert!(!applied.contains("also failed"), "{applied}");

    // If the rollback closed the socket, the address can be bound again.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match onetdns_core::udp::bind(added) {
            Ok(_) => break,
            Err(error) => assert!(
                std::time::Instant::now() < deadline,
                "the listener opened by the failed apply is still bound: {error}"
            ),
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let mut query = vec![0x4f, 0x4e, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["old", "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    client.send_to(&query, dns).unwrap();
    let mut reply = [0u8; 512];
    let (len, _) = client.recv_from(&mut reply).unwrap();
    assert!(len >= 12 && reply[..2] == [0x4f, 0x4e] && reply[2] & 0x80 != 0);

    let explained = control_request(control, "POST", "/v1/explain", "{\"qname\":\"old.test\"}");
    assert!(explained.contains("\"filter\":\"block"), "{explained}");
    let resolved = control_request(control, "POST", "/v1/resolve", "{\"qname\":\"old.test\"}");
    assert!(resolved.contains("\"rcode\":\"NXDOMAIN\""), "{resolved}");
    let explained = control_request(control, "POST", "/v1/explain", "{\"qname\":\"new.test\"}");
    assert!(explained.starts_with("HTTP/1.1 200"), "{explained}");
    assert!(!explained.contains("\"filter\":\"block"), "{explained}");
    let effective = control_request(control, "GET", "/v1/config/effective", "");
    assert!(!effective.contains("new.test"), "{effective}");
    assert!(!effective.contains(&added.to_string()), "{effective}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

    server.stop().unwrap();
    drop(occupied);
}

fn rebinding_config(zones: &str) -> Config {
    let text = format!(
        "control_listen = \"{}\"\n\
         control_token = \"hot-apply-test-token-0123456789\"\n{zones}",
        free_addr()
    );
    Config::from_toml_str(&text).unwrap()
}

#[test]
fn recursion_shows_no_forwarding_counts() {
    let forwarding = rebinding_config("upstreams = [\"192.0.2.53\"]\n");
    let handler = QueryHandler::build(forwarding.clone());
    let counted = |cfg: &Config| {
        onetdns_resolver::upstream::stats::upstreams_in_use(handler.forward(), cfg.backend)
    };
    assert!(
        counted(&forwarding).is_some(),
        "포워딩 중인데 업스트림 통계가 없습니다"
    );
    let recursing = Config {
        backend: onetdns_config::BackendKind::Recurse,
        ..forwarding
    };
    assert_eq!(handler.apply(&recursing, |_| Ok(())), Ok(true));
    assert!(
        counted(&recursing).is_none(),
        "재귀로 바꾼 뒤에도 쓰지 않는 포워더의 통계를 보입니다"
    );
}

#[test]
fn a_change_wakes_idle_loops_to_let_go_of_what_it_replaced() {
    let forwarding = rebinding_config("upstreams = [\"192.0.2.53\"]\n");
    let handler = QueryHandler::build(forwarding.clone());
    let (listeners, ran) = ListenerSet::idle();
    handler.listeners().set(&listeners);
    assert!(!ran(), "할 일이 없는 루프가 돌았습니다");
    let next = Config {
        upstream_concurrency: forwarding.upstream_concurrency + 1,
        ..forwarding
    };
    assert_eq!(handler.apply(&next, |_| Ok(())), Ok(true));
    onetdns_core::test_time::wait_until("쉬는 루프를 깨우지 않았습니다", ran);
}

#[test]
fn a_forwarder_built_again_keeps_counting_its_upstreams() {
    let forwarding = rebinding_config("upstreams = [\"192.0.2.53\"]\n");
    let handler = QueryHandler::build(forwarding.clone());
    let replaced = handler.forward().forwarder().unwrap();
    let answered = |ok| {
        replaced.add_stats(&[onetdns_forward::UpstreamStatReport {
            label: String::new(),
            key: replaced.stats()[0].key.clone(),
            queries: ok,
            ok,
            fail: 0,
            ewma_ms: 5.0,
        }]);
    };
    answered(3);
    let next = Config {
        upstream_concurrency: forwarding.upstream_concurrency + 1,
        ..forwarding
    };
    assert_eq!(handler.apply(&next, |_| Ok(())), Ok(true));
    answered(2);
    assert_eq!(
        handler.forward().forwarder().unwrap().stats()[0].ok,
        5,
        "새 포워더가 같은 업스트림의 통계를 잇지 않았습니다"
    );
}

#[test]
fn a_change_that_fails_never_serves_its_zones() {
    let dir = ScratchDir::new();
    let transferred = "[[secondary]]\norigin = \"held.test\"\nprimary = \"192.0.2.53\"\n";
    let handler = QueryHandler::build(rebinding_config(transferred));
    let held = "@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let held = onetdns_authority::parse_zone(held, "held.test").unwrap();
    onetdns_zones::swap_zone(
        &handler.zones().store,
        &mut handler.zones().ledger.lock_recover().journals,
        held.with_source_name("secondary".into()),
    );
    let before = handler.zones().store.load_full();

    let next = rebinding_config(&zone_entry(&dir, "added.test"));
    let serving = before.clone();
    let failed = handler.apply(&next, move |zones| {
        assert!(
            Arc::ptr_eq(&zones.store.load_full(), &serving),
            "적용이 끝나기 전에 영역을 바꿨습니다"
        );
        Err("port busy".into())
    });
    assert!(failed.is_err_and(|error| error.starts_with("port busy")));
    assert!(
        Arc::ptr_eq(&handler.zones().store.load_full(), &before),
        "실패한 적용이 영역을 바꿨습니다"
    );
    assert_eq!(handler.apply(&next, |_| Ok(())), Ok(true));
    let store = handler.zones().store.load();
    let origins: Vec<String> = store
        .zones()
        .map(|zone| zone.origin().to_ascii_lower())
        .collect();
    assert_eq!(origins, ["added.test"]);
}

#[test]
fn a_change_that_fails_takes_no_catalog_serial() {
    let dir = ScratchDir::new();
    let kept = zone_entry(&dir, "kept.test");
    let added = zone_entry(&dir, "added.test");
    let config =
        |rest: &str| rebinding_config(&format!("catalog_serve = \"catalog.test\"\n{rest}"));
    let handler = QueryHandler::build(config(&kept));
    let serial = || {
        let catalog = onetdns_proto::Name::from_str("catalog.test").unwrap();
        let store = handler.zones().store.load();
        store.zone_exact(&catalog).unwrap().soa().serial
    };
    let published = serial();

    let failing = config(&format!("{kept}{added}"));
    let failed = handler.apply(&failing, |_| Err("port busy".into()));
    assert!(failed.is_err());
    let same_zones = config(&format!("zonemd_check = true\n{kept}"));
    assert_eq!(handler.apply(&same_zones, |_| Ok(())), Ok(true));
    assert_eq!(serial(), published);
    assert_eq!(handler.apply(&failing, |_| Ok(())), Ok(true));
    assert_ne!(serial(), published);
}

#[test]
fn a_dynamic_update_while_a_change_applies_is_kept() {
    use onetdns_zones::change_zone;

    let dir = ScratchDir::new();
    let zone = zone_entry(&dir, "edited.test");
    let handler = QueryHandler::build(rebinding_config(&zone));
    let next = rebinding_config(&format!("zonemd_check = true\n{zone}"));
    let applied = handler.apply(&next, |zones| {
        let mut ledger = zones.ledger.lock_recover();
        let store = zones.store.load();
        let held = store.zones().next().ok_or("no zone")?;
        let mut updated = held.unpack(|_| false)?;
        let added = onetdns_authority::parse_added_records("www IN A 192.0.2.9", held)?;
        updated.extend(added.into_records())?;
        let home = held.home().clone();
        let journals = &mut ledger.journals;
        change_zone(&zones.store, journals, updated, home, Some(held), None)
            .map(drop)
            .map_err(|error| error.to_string())
    });
    assert_eq!(applied, Ok(true));
    let store = handler.zones().store.load();
    let www = onetdns_proto::Name::from_str("www.edited.test").unwrap();
    let answers = store
        .query(&www, onetdns_proto::RecordType::A)
        .map(|response| response.answers.len());
    assert_eq!(
        answers,
        Some(1),
        "설정을 적용하는 동안 들어온 동적 업데이트를 그 전에 만든 영역으로 덮었습니다"
    );
}

#[test]
fn hot_applied_zones_are_notified() {
    let dns = free_addr();
    let control = free_addr();
    let secondary = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    secondary
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let root = ScratchDir::new();
    let first = zone_entry(&root, "first.test");
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n\
             {first}\
             [[notify]]\naddress = \"{}\"\n",
        secondary.local_addr().unwrap()
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();

    let server = Running::serving(
        cfg,
        Some(StartFile {
            text: text.into(),
            runs: true,
        }),
        Some(path.clone()),
        ServeShared::default(),
    );

    let snippet = format!("{first}{}", zone_entry(&root, "added.test"));
    let applied = control_request(control, "POST", "/v1/config/apply", &snippet);
    assert!(applied.starts_with("HTTP/1.1 200"), "{applied}");

    // The startup NOTIFY for first.test keeps coming back, so only the new zone counts.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut wire = [0u8; 2048];
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "핫 적용으로 더한 영역의 NOTIFY 가 오지 않았습니다"
        );
        let Ok((length, _)) = secondary.recv_from(&mut wire) else {
            continue;
        };
        let Ok(request) = onetdns_proto::Message::parse(&wire[..length]) else {
            continue;
        };
        if request.header.opcode == 4
            && request
                .question
                .as_ref()
                .is_some_and(|question| question.name.to_ascii_lower() == "added.test")
        {
            break;
        }
    }

    server.stop().unwrap();
}

#[test]
fn hot_applied_chain_keys_reach_the_response_features() {
    let dns = free_addr();
    let control = free_addr();
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             block_rules = [\"||blocked.test^\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();

    let server = Running::serving(
        cfg,
        Some(StartFile {
            text: text.into(),
            runs: true,
        }),
        Some(path.clone()),
        ServeShared::default(),
    );

    // Family 1 (IPv4), source prefix 24, scope prefix 0, address 192.0.2.
    let subnet = vec![0, 1, 24, 0, 192, 0, 2];
    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let echoed = |id: u16| {
        let mut query = onetdns_proto::Message::query(
            id,
            onetdns_proto::Name::from_str("blocked.test").unwrap(),
            onetdns_proto::RecordType::A,
        );
        let mut edns = onetdns_proto::Edns::default();
        edns.options.set(onetdns_proto::EDNS_CLIENT_SUBNET, &subnet);
        query.edns = Some(edns);
        client.send_to(&query.try_encode().unwrap(), dns).unwrap();
        let mut reply = [0u8; 512];
        let (len, _) = client.recv_from(&mut reply).unwrap();
        let response = onetdns_proto::Message::parse(&reply[..len]).unwrap();
        assert_eq!(response.header.id, id);
        let subnet = response.option(onetdns_proto::EDNS_CLIENT_SUBNET);
        subnet.map(<[u8]>::to_vec)
    };
    assert_eq!(
        echoed(1),
        None,
        "ECS 를 쓰지 않는 동안에는 되돌려 줄 옵션이 없습니다"
    );

    let applied = control_request(
        control,
        "POST",
        "/v1/config/apply",
        "ecs_mode = \"send\"\necs_custom_ip = \"203.0.113.1\"\n",
    );
    assert!(applied.contains("\"mode\":\"hot_reload\""), "{applied}");
    assert_eq!(
        echoed(2),
        Some(subnet.clone()),
        "ECS 를 켠 뒤에는 클라이언트가 보낸 옵션을 SCOPE 0 으로 되돌려 줘야 합니다"
    );

    server.stop().unwrap();
}

#[test]
fn a_change_that_restarts_the_service_is_announced() {
    let dns = free_addr();
    let control = free_addr();
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();

    let shared = ServeShared::default();
    let file = StartFile {
        text: text.into(),
        runs: true,
    };
    let server = Running::serving(cfg, Some(file), Some(path.clone()), shared.clone());

    let keys = |response: &str, name: &str| -> Vec<String> {
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        onetdns_core::json::parse(body)
            .unwrap()
            .get(name)
            .and_then(|value| value.as_array())
            .unwrap_or_else(|| panic!("{name} is missing: {body}"))
            .iter()
            .map(|key| key.as_str().unwrap().to_string())
            .collect()
    };
    let schema = control_request(control, "GET", "/v1/config/schema", "");
    let hot = keys(&schema, "hot_reload_keys");
    assert!(!hot.contains(&"run_as_user".to_string()), "{hot:?}");
    assert!(hot.contains(&"block_rules".to_string()), "{hot:?}");

    let post = |path: &str, body: &str| control_request(control, "POST", path, body);
    let restarts = |response: &str| {
        let restarts = response.contains("\"restart_required\":true");
        assert!(restarts || response.contains("\"restart_required\":false"));
        restarts
    };
    for (path, cold, hot) in [
        (
            "/v1/config/diff",
            "run_as_user = \"nobody\"\n",
            "block_rules = [\"||blocked.test^\"]\n",
        ),
        (
            "/v1/config/set/diff",
            "{\"run_as_user\":\"nobody\"}",
            "{\"block_rules\":[\"||blocked.test^\"]}",
        ),
    ] {
        let preview = post(path, cold);
        assert_eq!(keys(&preview, "service_restart"), ["run_as_user"]);
        assert!(restarts(&preview), "{preview}");
        let preview = post(path, hot);
        assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
        assert!(!restarts(&preview), "{preview}");
    }
    let set = "/v1/config/set/diff";
    assert!(!restarts(&post(set, "{\"run_as_user\":null}")));
    let rejected = post(set, "{\"no_such\":1}");
    assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");

    let saved = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("run_as_user = \"nobody\"\n{saved}")).unwrap();
    let status = control_request(control, "GET", "/v1/config/status", "");
    assert_eq!(keys(&status, "changed_keys"), ["run_as_user"]);
    assert_eq!(keys(&status, "service_restart"), ["run_as_user"]);
    assert!(restarts(&status), "{status}");
    let preview = post(set, "{\"run_as_user\":\"nobody\"}");
    assert_eq!(keys(&preview, "service_restart"), ["run_as_user"]);
    assert!(keys(&preview, "changed").is_empty(), "{preview}");
    let preview = post(set, "{\"block_rules\":[\"||blocked.test^\"]}");
    assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
    assert_eq!(keys(&preview, "service_restart"), ["run_as_user"]);
    assert!(restarts(&preview), "{preview}");
    std::fs::write(&path, saved).unwrap();

    let applied = post("/v1/config/apply", "run_as_user = \"nobody\"\n");
    assert!(
        applied.contains("\"mode\":\"service_restart\""),
        "{applied}"
    );

    server.stop().unwrap();
}

#[test]
fn client_upstreams_change_without_a_restart() {
    use crate::testing::ask_udp;
    use onetdns_core::test_sockets::upstream_answering;
    use std::net::Ipv4Addr;

    let answers = [1, 2, 3].map(|last| Ipv4Addr::new(192, 0, 2, last));
    let [default, first, second] = answers.map(upstream_answering);
    let (dns, control) = (free_addr(), free_addr());
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://{default}\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
    );
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    std::fs::write(&path, &text).unwrap();
    let server = Running::serving(
        Config::from_toml_str(&text).unwrap(),
        None,
        Some(path),
        ServeShared::default(),
    );
    let routed = |upstream: &str| {
        let clients = format!(
            "clients = [{{ name = \"routed\", ids = [\"127.0.0.1\"], upstreams = [\"{upstream}\"] }}]\n"
        );
        control_request(control, "POST", "/v1/config/apply", &clients)
    };
    let asked = |id| ask_udp(dns, id, "routed.test");
    assert_eq!(asked(1), Ok(answers[0]));
    for (id, upstream, answer) in [(2, first, answers[1]), (3, second, answers[2])] {
        let applied = routed(&format!("udp://{upstream}"));
        assert!(applied.contains("\"mode\":\"hot_reload\""), "{applied}");
        assert_eq!(asked(id), Ok(answer));
    }
    let refused = routed(&format!("udp://{dns}"));
    assert!(refused.starts_with("HTTP/1.1 4"), "{refused}");
    assert_eq!(asked(4), Ok(answers[2]));
    let applied = control_request(control, "POST", "/v1/config/apply", "clients = []\n");
    assert!(applied.contains("\"mode\":\"hot_reload\""), "{applied}");
    assert_eq!(asked(5), Ok(answers[0]));

    server.stop().unwrap();
}

#[test]
fn a_view_client_gets_the_view_address_for_a_name_another_client_cached() {
    use crate::testing::ask_udp_from;
    use onetdns_core::test_sockets::upstream_answering;
    use std::net::Ipv4Addr;

    let dns = free_addr();
    let control = free_addr();
    let upstream = upstream_answering(Ipv4Addr::new(7, 7, 7, 7));
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let view = |address: &str| {
        format!(
            "views = [{{ name = \"lab\", clients = [\"127.0.0.2/32\"], \
             local_a = [[\"printer.test\", \"{address}\"]] }}]\n"
        )
    };
    let text = format!(
        "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://{upstream}\"]\n\
             release_check = false\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n\
             {}",
        view("192.168.1.5")
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();

    let server = Running::serving(
        cfg,
        Some(StartFile {
            text: text.into(),
            runs: true,
        }),
        Some(path.clone()),
        ServeShared::default(),
    );

    let check = |stage: &str, view_address: Ipv4Addr, id: u16| {
        let ask = |source: Ipv4Addr, id: u16| {
            ask_udp_from(source, dns, id, "printer.test").unwrap_or_else(|error| panic!("{error}"))
        };
        assert_eq!(
            ask(Ipv4Addr::new(127, 0, 0, 1), id),
            Ipv4Addr::new(7, 7, 7, 7),
            "{stage}: 대조군이 무효입니다: 뷰 밖의 클라이언트는 업스트림의 답을 받아야 합니다"
        );
        assert_eq!(
            ask(Ipv4Addr::new(127, 0, 0, 2), id + 1),
            view_address,
            "{stage}: 다른 클라이언트가 캐시에 넣은 이름이라도 뷰가 맡은 클라이언트는 뷰의 주소를 받아야 합니다"
        );
    };
    check("시작", Ipv4Addr::new(192, 168, 1, 5), 1);
    let applied = control_request(control, "POST", "/v1/config/apply", &view("192.168.1.6"));
    assert!(applied.contains("\"mode\":\"hot_reload\""), "{applied}");
    check("핫 적용", Ipv4Addr::new(192, 168, 1, 6), 3);

    server.stop().unwrap();
}

#[test]
fn a_view_finds_its_device_by_mac_from_the_start_and_after_a_hot_apply() {
    use crate::testing::ask_udp_from;
    use onetdns_core::test_sockets::upstream_answering;
    use std::net::Ipv4Addr;

    let upstream = upstream_answering(Ipv4Addr::new(7, 7, 7, 7));
    let view = "views = [{ name = \"lab\", clients = [\"AA-BB-CC-DD-EE-0F\"], \
                local_a = [[\"printer.test\", \"192.168.1.5\"]] }]\n";
    for (stage, at_start) in [("시작", true), ("핫 적용", false)] {
        let dns = free_addr();
        let control = free_addr();
        let root = ScratchDir::new();
        let path = root.join("OnetDNS.toml");
        let text = format!(
            "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://{upstream}\"]\n\
             release_check = false\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n\
             {}",
            if at_start { view } else { "" }
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = Config::from_toml_str(&text).unwrap();
        let shared = ServeShared {
            mac_cache: onetdns_edge::mac::MacCache::fixed(std::collections::HashMap::from([(
                "127.0.0.2".parse().unwrap(),
                onetdns_core::mac::MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]),
            )])),
            ..ServeShared::default()
        };

        let server = Running::serving(
            cfg,
            Some(StartFile {
                text: text.into(),
                runs: true,
            }),
            Some(path.clone()),
            shared,
        );

        let ask = |source: Ipv4Addr, id: u16| {
            ask_udp_from(source, dns, id, "printer.test").unwrap_or_else(|error| panic!("{error}"))
        };
        if !at_start {
            assert_eq!(
                ask(Ipv4Addr::new(127, 0, 0, 2), 1),
                Ipv4Addr::new(7, 7, 7, 7),
                "대조군이 무효입니다: 뷰가 없는 설정에서는 업스트림의 답을 받아야 합니다"
            );
            let applied = control_request(control, "POST", "/v1/config/apply", view);
            assert!(applied.contains("\"mode\":\"hot_reload\""), "{applied}");
        }
        assert_eq!(
            ask(Ipv4Addr::new(127, 0, 0, 2), 2),
            Ipv4Addr::new(192, 168, 1, 5),
            "{stage}: MAC 주소로 적은 뷰는 이웃 표에서 찾은 장치에 뷰의 주소로 답해야 합니다"
        );
        assert_eq!(
            ask(Ipv4Addr::new(127, 0, 0, 1), 3),
            Ipv4Addr::new(7, 7, 7, 7),
            "{stage}: 대조군이 무효입니다: 이웃 표에 없는 클라이언트는 업스트림의 답을 받아야 합니다"
        );

        server.stop().unwrap();
    }
}

#[test]
fn the_wait_ends_when_the_next_try_is_due() {
    let (end, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (stop, reload) = (Signal::default(), Signal::default());
        let tries = std::cell::Cell::new(0);
        let between = || {
            if tries.replace(tries.get() + 1) > 0 {
                stop.raise();
            }
            Some(Instant::now() + Duration::from_millis(10))
        };
        let links = crate::link::Links::default();
        end.send(wait_for_wake(&reload, Some(&stop), &links, &between))
    });
    assert!(matches!(ended.recv_timeout(WAIT), Ok(Wake::Stop)));
}

#[test]
fn the_wait_ends_as_soon_as_a_stop_a_reload_or_a_successor_arrives() {
    type Raise = fn(&Signal, &Signal, &crate::link::Links);
    let raises: [(&str, Raise); 3] = [
        ("stop", |stop, _, _| stop.raise()),
        ("reload", |_, reload, _| reload.raise()),
        ("successor", |_, _, links| {
            links.offer(crate::link::testing::link().0)
        }),
    ];
    for (name, raise) in raises {
        let (stop, reload) = (Signal::default(), Signal::default());
        let links = crate::link::Links::default();
        let (ended, waited) = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let limit = || Some(Instant::now() + WAIT);
                let wake = wait_for_wake(&reload, Some(&stop), &links, &limit);
                (wake, Instant::now())
            });
            std::thread::sleep(Duration::from_millis(50));
            let raised = Instant::now();
            raise(&stop, &reload, &links);
            let (wake, ended) = waiter.join().unwrap();
            (wake, ended.saturating_duration_since(raised))
        });
        let ended = match ended {
            Wake::Stop => "stop",
            Wake::Reload => "reload",
            Wake::Successor(_) => "successor",
        };
        assert_eq!(ended, name, "대기는 알린 요청으로 끝나야 합니다");
        assert!(waited < WAIT / 2, "{name} 요청이 대기를 끝내지 않았습니다");
    }
}
