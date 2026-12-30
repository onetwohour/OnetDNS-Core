use super::testing::{QueryHandler, Running};
use super::*;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::free_addr;
use std::net::SocketAddr;

use onetdns_core::MutexExt;

use crate::testing::WAIT;

/// Runs the generation loop over a file holding `asked`, with `last` as the last text that started.
/// `serve` sees each generation's listen port and file; the file must never change.
fn run_generations_over(
    asked: &str,
    last: Option<&str>,
    failed: &StartFailureSlot,
    dashboard: &JobGroup,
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
/// The file holds what was asked for, which can include what the cluster agreed on, so a start that
/// fails must not overwrite it: the last text that started runs in its place, and a reload tries
/// the file again. Why the file did not start stays for the status to report.
fn a_config_that_cannot_start_stays_in_the_file_while_the_last_one_runs() {
    let failed = StartFailureSlot::default();
    let mut started = Vec::new();
    run_generations_over(
        ASKED,
        Some(LAST),
        &failed,
        &JobGroup::default(),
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
/// A file that does not parse falls back the same way, and the generation still judges later
/// changes against what the file held. The status reads that error from the file itself, so no
/// start failure is kept for it.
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
        &JobGroup::default(),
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
/// With nothing that started before, or when what failed is the last text itself, there is nothing
/// to fall back to; when the last text fails too, both errors are reported.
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
            &JobGroup::default(),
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
/// A generation that reloads leaves the dashboard running for the next one. When the next cannot
/// start, the dashboard would otherwise run with no generation behind it until the process exits.
fn the_loop_stops_the_dashboard_when_no_generation_follows_a_reload() {
    let dashboard = JobGroup::default();
    let stop = Arc::new(AtomicBool::new(false));
    dashboard
        .lock()
        .register("dashboard|left".to_string(), stop.clone());
    let mut calls = 0;
    let result = run_generations_over(
        ASKED,
        None,
        &StartFailureSlot::default(),
        &dashboard,
        |port, _| {
            calls += 1;
            if calls == 1 {
                Ok(true)
            } else {
                Err(format!("could not bind {port}").into())
            }
        },
    );
    result.expect_err("다음 세대가 시작하지 못했는데 루프가 끝나지 않음");
    assert!(
        stop.load(Ordering::SeqCst),
        "다음 세대 없이 끝났는데 남은 대시보드를 멈추지 않음"
    );
}

#[test]
/// A generation that runs the last text in place of the file leaves that text as the last applied
/// one; recording the file would make the next failure fall back to the text that just failed. The
/// start failure goes once the file runs.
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
/// Otherwise the next attempt fails too.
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
/// A handoff retires the control group before the successor serves the management socket; by
/// then this process must no longer accept on it.
fn the_management_api_stops_accepting_before_its_group_retires() {
    let control = free_addr();
    let mut cfg = Config::default();
    cfg.control_listen = Some(control);
    cfg.listen = vec![free_addr()];
    cfg.workers = 1;
    let shared = ServeShared::default();
    let generation = Running::serving(cfg, None, None, shared.clone());

    // From here on only the listener's own handle keeps the socket open.
    drop(shared.control_listener.lock_recover().take());
    shared.control_jobs.retire_all();
    assert!(
        std::net::TcpStream::connect_timeout(&control, Duration::from_secs(3)).is_err(),
        "the management API still listened after its group retired"
    );

    generation.stop().unwrap();
}

#[test]
/// Both management listeners serve one generation; the HTTPS one with the encrypted DNS
/// certificate, at the public origin only.
fn the_management_api_answers_over_http_and_https_together() {
    use std::io::{Read as _, Write as _};

    let (control, https) = (free_addr(), free_addr());
    let mut cfg = Config::default();
    cfg.control_listen = Some(control);
    cfg.control_listen_https = Some(https);
    cfg.control_public_origins =
        vec![onetdns_core::HttpsOrigin::parse("https://admin.example.com").unwrap()];
    cfg.tls_self_signed_host = Some("admin.example.com".to_string());
    cfg.listen = vec![free_addr()];
    cfg.workers = 1;
    let generation = Running::serving(cfg, None, None, ServeShared::default());

    let mut plain = std::net::TcpStream::connect(control).unwrap();
    plain
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(plain, "GET /v1/auth HTTP/1.1\r\nHost: {control}\r\n\r\n").unwrap();
    let mut response = String::new();
    plain.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    let mut tcp = std::net::TcpStream::connect(https).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let client = onetdns_tls::ClientConfig {
        server_name: "admin.example.com".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(
            onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![b"http/1.1".to_vec()],
        ..Default::default()
    };
    let conn = onetdns_tls::client_handshake(&mut tcp, client).expect("TLS 핸드셰이크");
    let mut tls = onetdns_tls::TlsStream::new(conn, tcp);
    tls.write_all(b"GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    generation.stop().unwrap();
}

#[test]
/// RFC 9539 resolvers ask authoritative servers on DoT and DoQ without checking the
/// certificate; zones served here must answer there as they do over Do53.
fn local_zones_answer_opportunistic_dot_and_doq() {
    use onetdns_forward::{AuthorityExchange, EncryptedRoute, Encryption};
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
        let deadline = Instant::now() + Duration::from_secs(5);
        let response = AuthorityExchange::encrypted(route, &query, deadline)
            .and_then(|exchange| exchange.run(&query))
            .unwrap_or_else(|error| panic!("{encryption:?}: {error:?}"));
        assert!(response.header.authoritative, "{encryption:?}");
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
/// The run loop restarts a failed generation with the last config, so one process runs several
/// generations. A missing user is used, so no real privileges change.
fn every_generation_fails_when_privileges_cannot_be_dropped() {
    for generation in 1..=2 {
        let mut cfg = Config::default();
        cfg.listen = vec![free_addr()];
        cfg.do_tcp = false;
        cfg.workers = 1;
        cfg.run_as_user = Some("onetdns-missing-test-user".into());

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready_stop = stop.clone();
        let result = serve(
            cfg,
            None,
            None,
            Default::default(),
            Some(stop),
            Some(Box::new(move || {
                ready_stop.store(true, std::sync::atomic::Ordering::SeqCst);
            })),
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

/// A `[[zones]]` entry for a small zone `origin`, whose file goes in `dir`.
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

fn control_request(addr: SocketAddr, method: &str, path: &str, body: &str) -> String {
    use std::io::{Read, Write};
    let content_type = match path {
        "/v1/config/apply" | "/v1/config/diff" | "/v1/config/validate" => "application/toml",
        _ => "application/json",
    };
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer hot-apply-test-token-0123456789\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
/// The config file reverts; blocking rules swapped early would answer with rules not in the
/// file and silently vanish at the next restart. Preflight does not read zone file contents, so
/// this config is refused only on the swap path.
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
/// A DNS listener takes the port the dashboard leaves in the same change, the dashboard takes it
/// back once DNS leaves it, and the two trade ports.
fn a_port_moves_between_the_dashboard_and_dns_in_one_hot_apply() {
    let answer = std::net::Ipv4Addr::new(192, 0, 2, 9);
    let upstream = crate::testing::upstream_answering(answer);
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
/// A flush clears the caches of client upstream routes, not only the default one.
fn a_flush_clears_the_caches_of_client_routes() {
    let answer = std::net::Ipv4Addr::new(192, 0, 2, 10);
    let upstream = crate::testing::upstream_answering(answer);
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
/// The restart hooks keep the management API, and the management API keeps hot apply. Were hot
/// apply to keep the hooks in turn, nothing a generation built would be freed: every reload would
/// keep the last generation's filters and zones, and its query log stayed open.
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
    assert!(
        built.upgrade().is_none(),
        "끝난 세대가 만든 상태는 남지 않아야 합니다"
    );
}

#[test]
/// The audit log is how an operator finds who changed what; a restart or an update must not erase
/// it. Each generation gets its own shared state, as a new process would.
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
/// The new generation would end on the zone file it cannot load. Only the files are at fault, so
/// nothing that reads the settings alone finds it.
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
             control_token = \"hot-apply-test-token-0123456789\"\n\
             [[clients]]\nname = \"office\"\nids = [\"192.0.2.0/24\"]\n\
             upstreams = [\"192.0.2.9\"]\n"
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();
    let server = Running::serving(cfg, None, Some(path.clone()), ServeShared::default());
    let before = std::fs::read_to_string(&path).unwrap();

    let snippet = format!("min_ttl = 120\n{}", zone_entry(&root, "torn.test"));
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
/// Opening an extra listen address succeeds, then moving the control address to a busy port
/// fails. A leftover new address would answer for a config not in the file; the original
/// address must keep answering with the old blocking rules.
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
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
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

/// A config of `zones` whose management address is a new one each time.
fn rebinding_config(zones: &str) -> Config {
    let text = format!(
        "control_listen = \"{}\"\n\
         control_token = \"hot-apply-test-token-0123456789\"\n{zones}",
        free_addr()
    );
    Config::from_toml_str(&text).unwrap()
}

#[test]
/// The list shows counts by position, so those of a forwarder no query reaches would pass for the
/// listed upstreams'.
fn recursion_shows_no_forwarding_counts() {
    let forwarding = rebinding_config("upstreams = [\"192.0.2.53\"]\n");
    let handler = QueryHandler::build(forwarding.clone());
    assert!(
        handler.counts_upstreams(),
        "포워딩 중인데 업스트림 통계가 없습니다"
    );
    let recursing = Config {
        backend: onetdns_config::BackendKind::Recurse,
        ..forwarding
    };
    assert_eq!(handler.apply(&recursing, |_| Ok(())), Ok(true));
    assert!(
        !handler.counts_upstreams(),
        "재귀로 바꾼 뒤에도 쓰지 않는 포워더의 통계를 보입니다"
    );
}

#[test]
fn a_forwarder_built_again_keeps_counting_its_upstreams() {
    let forwarding = rebinding_config("upstreams = [\"192.0.2.53\"]\n");
    let handler = QueryHandler::build(forwarding.clone());
    let replaced = handler.upstream_stats().unwrap();
    let answered = |ok| {
        replaced.add(&[onetdns_forward::UpstreamStatReport {
            label: String::new(),
            key: replaced.snapshot()[0].key.clone(),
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
    // A query still finishing on the replaced forwarder.
    answered(2);
    assert_eq!(
        handler.upstream_stats().unwrap().snapshot()[0].ok,
        5,
        "새 포워더가 같은 업스트림의 통계를 잇지 않았습니다"
    );
}

#[test]
/// A secondary may take a zone as soon as it is served, and would keep it once the old one is back
/// under a lower serial. A transferred zone that was never saved could not come back at all.
fn a_change_that_fails_never_serves_its_zones() {
    let dir = ScratchDir::new();
    let transferred = "[[secondary]]\norigin = \"held.test\"\nprimary = \"192.0.2.53\"\n";
    let handler = QueryHandler::build(rebinding_config(transferred));
    let held = "@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let held = onetdns_authority::parse_zone(held, "held.test").unwrap();
    crate::zones::swap_zone(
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
/// With a serial taken by the failed change, the same catalog would go out again under another one
/// at the next change.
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
/// The new zones are built before the listeners reopen and served after that. A dynamic update,
/// which does not wait for the config lock, must not be lost in between.
fn a_dynamic_update_while_a_change_applies_is_kept() {
    use crate::zones::{change_zone, zone_records_without_closing_soa, Replaced};

    let dir = ScratchDir::new();
    let zone = zone_entry(&dir, "edited.test");
    let handler = QueryHandler::build(rebinding_config(&zone));
    let next = rebinding_config(&format!("zonemd_check = true\n{zone}"));
    let applied = handler.apply(&next, |zones| {
        let mut ledger = zones.ledger.lock_recover();
        let store = zones.store.load();
        let held = store.zones().next().ok_or("no zone")?;
        let records = zone_records_without_closing_soa(held);
        let mut updated = records.clone();
        updated.extend(onetdns_authority::parse_added_records(
            "www IN A 192.0.2.9",
            held,
        )?);
        let replaced = Replaced {
            zone: held,
            records: &records,
        };
        let home = held.home().clone();
        let journals = &mut ledger.journals;
        change_zone(&zones.store, journals, updated, home, Some(replaced), None)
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
/// Secondaries hear of a zone a hot apply added only through NOTIFY: they have no refresh timer for
/// a zone they have never transferred.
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

    // The startup NOTIFY for first.test keeps coming back unanswered, so only the new zone counts.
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
                .questions
                .first()
                .is_some_and(|question| question.name.to_ascii_lower() == "added.test")
        {
            break;
        }
    }

    server.stop().unwrap();
}

#[test]
/// `ecs_mode` and `ecs_custom_ip` rebuild the chain but also decide whether the client's ECS
/// option is echoed; a feature set left on the old config would skip the echo RFC 7871 requires
/// after ECS is turned on.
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
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let echoed = |id: u16| {
        let mut query = onetdns_proto::Message::query(
            id,
            onetdns_proto::Name::from_str("blocked.test").unwrap(),
            onetdns_proto::RecordType::A,
        );
        let mut edns = onetdns_proto::Edns::default();
        edns.set_client_subnet(subnet.clone());
        query.additionals.push(edns.try_to_record().unwrap());
        client.send_to(&query.try_encode().unwrap(), dns).unwrap();
        let mut reply = [0u8; 512];
        let (len, _) = client.recv_from(&mut reply).unwrap();
        let response = onetdns_proto::Message::parse(&reply[..len]).unwrap();
        assert_eq!(response.header.id, id);
        response
            .opt()
            .and_then(onetdns_proto::Edns::from_record)
            .and_then(|edns| edns.client_subnet().map(<[u8]>::to_vec))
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
/// Route chains are built only at generation start, so chain settings restart the service. The
/// dashboard asks `/v1/config/diff` in the raw editor, `/v1/config/set/diff` in the settings
/// view and `/v1/config/status` when applying the saved file, and labels follow the schema and
/// status classification. Any of them answering hot applies without asking, so all must match
/// what applying does.
fn client_routes_make_chain_changes_announce_a_restart() {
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
             control_token = \"hot-apply-test-token-0123456789\"\n\
             [[clients]]\nname = \"office\"\nids = [\"192.0.2.0/24\"]\n\
             upstreams = [\"192.0.2.9\"]\n"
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
    let conditional = keys(&schema, "conditional_hot_reload_keys");
    assert!(!hot.contains(&"min_ttl".to_string()), "{hot:?}");
    assert!(
        conditional.contains(&"min_ttl".to_string()),
        "{conditional:?}"
    );
    assert!(hot.contains(&"block_rules".to_string()), "{hot:?}");

    let preview = control_request(control, "POST", "/v1/config/diff", "min_ttl = 120\n");
    assert_eq!(keys(&preview, "service_restart"), ["min_ttl"]);
    assert!(preview.contains("\"restart_required\":true"), "{preview}");
    let preview = control_request(
        control,
        "POST",
        "/v1/config/diff",
        "block_rules = [\"||blocked.test^\"]\n",
    );
    assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
    assert!(preview.contains("\"restart_required\":false"), "{preview}");

    let preview = control_request(control, "POST", "/v1/config/set/diff", "{\"min_ttl\":120}");
    assert_eq!(keys(&preview, "service_restart"), ["min_ttl"]);
    assert!(preview.contains("\"restart_required\":true"), "{preview}");
    let preview = control_request(
        control,
        "POST",
        "/v1/config/set/diff",
        "{\"block_rules\":[\"||blocked.test^\"]}",
    );
    assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
    assert!(preview.contains("\"restart_required\":false"), "{preview}");
    let preview = control_request(control, "POST", "/v1/config/set/diff", "{\"min_ttl\":null}");
    assert!(preview.contains("\"restart_required\":false"), "{preview}");
    let rejected = control_request(control, "POST", "/v1/config/set/diff", "{\"no_such\":1}");
    assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");

    let saved = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("min_ttl = 120\n{saved}")).unwrap();
    let status = control_request(control, "GET", "/v1/config/status", "");
    assert_eq!(keys(&status, "changed_keys"), ["min_ttl"]);
    assert_eq!(keys(&status, "service_restart"), ["min_ttl"]);
    assert!(status.contains("\"restart_required\":true"), "{status}");
    assert_eq!(keys(&status, "conditional_hot_reload_keys"), conditional);
    let preview = control_request(control, "POST", "/v1/config/set/diff", "{\"min_ttl\":120}");
    assert_eq!(keys(&preview, "service_restart"), ["min_ttl"]);
    assert!(keys(&preview, "changed").is_empty(), "{preview}");
    let preview = control_request(
        control,
        "POST",
        "/v1/config/set/diff",
        "{\"block_rules\":[\"||blocked.test^\"]}",
    );
    assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
    assert_eq!(keys(&preview, "service_restart"), ["min_ttl"]);
    assert!(preview.contains("\"restart_required\":true"), "{preview}");
    std::fs::write(&path, saved).unwrap();

    let applied = control_request(control, "POST", "/v1/config/apply", "min_ttl = 120\n");
    assert!(
        applied.contains("\"mode\":\"service_restart\""),
        "{applied}"
    );

    server.stop().unwrap();
}

#[test]
/// The fast paths answer from the shared cache before any view is asked, so a view that lists
/// names must close them, at start and after a hot apply. Another client caches the name first:
/// with nothing cached, a fast path left open would miss and the view would answer anyway.
fn a_view_client_gets_the_view_address_for_a_name_another_client_cached() {
    use crate::testing::{ask_udp_from, upstream_answering};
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
/// Lookups in the neighbor table are off until a config names a MAC address, so the generation
/// start and the hot apply must each turn them on for the config they bring.
fn a_view_finds_its_device_by_mac_from_the_start_and_after_a_hot_apply() {
    use crate::testing::{ask_udp_from, upstream_answering};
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
            mac_cache: crate::os::mac::MacCache::fixed(std::collections::HashMap::from([(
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
/// The stop is set without a wake, so only a wait that ends when due finds it.
fn the_wait_ends_when_the_next_try_is_due() {
    let (end, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (stop, reload) = (AtomicBool::new(false), AtomicBool::new(false));
        let waker = Arc::new(Waker::new().unwrap());
        let between = || {
            stop.store(true, Ordering::Relaxed);
            Some(Instant::now() + Duration::from_millis(10))
        };
        let links = handoff::Links::default();
        end.send(wait_for_wake(
            &reload,
            Some(&stop),
            &links,
            &waker,
            &between,
        ))
    });
    assert!(matches!(ended.recv_timeout(WAIT), Ok(Wake::Stop)));
}

#[test]
fn the_wait_ends_as_soon_as_a_stop_a_reload_or_a_successor_arrives() {
    type Raise = fn(&AtomicBool, &AtomicBool, &handoff::Links);
    let raises: [(&str, Raise); 3] = [
        ("stop", |stop, _, _| crate::threads::raise(stop)),
        ("reload", |_, reload, _| crate::threads::raise(reload)),
        ("successor", |_, _, links| {
            links.offer(handoff::testing::link().0)
        }),
    ];
    for (name, raise) in raises {
        let (stop, reload) = (AtomicBool::new(false), AtomicBool::new(false));
        let links = handoff::Links::default();
        let waker = Arc::new(Waker::new().unwrap());
        let (ended, waited) = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let limit = || Some(Instant::now() + WAIT);
                let wake = wait_for_wake(&reload, Some(&stop), &links, &waker, &limit);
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
