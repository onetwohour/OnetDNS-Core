use super::*;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use onetdns_core::tcp::DRAIN_IDLE;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::{free_addr, held_upstream};
use onetdns_core::test_time::{wait_until, WAIT};

use crate::generation::testing::Running;
use crate::link::testing::link;
use crate::link::Links;
use crate::testing::{framed_query, send_tcp, QueryLoad};

const OLD_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const NEW_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

#[test]
fn a_drain_ends_with_the_last_connection() {
    let (successor, _predecessor) = link();
    let limit = Duration::from_secs(30);
    let began = Instant::now();
    let mut open = 3;
    let drained = || {
        open -= 1;
        open == 0
    };
    assert_eq!(
        wait_for_drain(&successor, began + limit, &[], drained),
        Ok(())
    );
    assert!(began.elapsed() < limit, "연결이 다 닫혔는데 기다렸습니다");
}

fn config(dns: SocketAddr, answer: Ipv4Addr, extra: &str) -> Config {
    Config::from_toml_str(&format!(
        "listen = [\"{dns}\"]\n\
         workers = 2\n\
         backend = \"forward\"\n\
         upstream_urls = [\"udp://192.0.2.1:53\"]\n\
         block_rules = [\"||handover.test^\"]\n\
         block_response = \"custom\"\n\
         block_ipv4 = \"{answer}\"\n{extra}"
    ))
    .unwrap()
}

fn start_successor(
    cfg: Config,
    config_path: Option<PathBuf>,
    links: &Links,
    shared: crate::generation::ServeShared,
) -> Running {
    let (successor, predecessor) = link();
    *shared.links.predecessor.lock_recover() = Some(predecessor);
    links.offer(successor);
    Running::start(cfg, None, config_path, shared)
}

const PACE: Duration = Duration::from_millis(10);

/// One at a time, so the load of one does not slow another past its deadlines.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock_recover()
}

#[test]
fn a_successor_takes_over_a_running_generation_without_dropping_queries() {
    let _serial = one_at_a_time();
    let dns = free_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(dns, OLD_ANSWER, ""), None, None, old_shared);
    let mut load = QueryLoad::start(dns, [OLD_ANSWER, NEW_ANSWER]);

    let new = start_successor(
        config(dns, NEW_ANSWER, ""),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the running generation did not hand over", || {
        old.is_finished() || new.is_finished()
    });
    assert!(!new.is_finished(), "the successor ended");
    assert!(new.is_ready(), "the successor is not ready");
    let reload = old.join().expect("the running generation failed");
    assert!(
        !reload,
        "the running generation asked for a reload instead of ending"
    );
    load.wait_for_more(NEW_ANSWER, "the successor did not answer");

    let unanswered = load.finish();
    new.stop().expect("the successor failed");
    assert!(
        unanswered.only_refused(),
        "queries went unanswered: {unanswered}"
    );
}

#[test]
fn a_failed_successor_hands_the_service_back() {
    let _serial = one_at_a_time();
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let dns = free_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(dns, OLD_ANSWER, ""), None, None, old_shared);
    let mut load = QueryLoad::start(dns, [OLD_ANSWER, NEW_ANSWER]);

    let failing = format!("control_listen = \"{}\"\n", busy.local_addr().unwrap());
    let new = start_successor(
        config(dns, NEW_ANSWER, &failing),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the successor did not end", || new.is_finished());
    assert!(new.join().is_err(), "the successor started");
    assert!(!old.is_finished(), "the running generation ended");
    load.wait_for_more(OLD_ANSWER, "the running generation did not serve again");

    let unanswered = load.finish();
    old.stop().expect("the running generation failed");
    assert!(
        unanswered.only_refused(),
        "queries went unanswered: {unanswered}"
    );
}

struct AskingConnection {
    stop: Arc<AtomicBool>,
    answered: Arc<AtomicU64>,
    thread: std::thread::JoinHandle<()>,
}

impl AskingConnection {
    fn open(dns: SocketAddr) -> Self {
        let mut stream = std::net::TcpStream::connect(dns).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let mut ask = move |id: u16| -> std::io::Result<()> {
            stream.write_all(&framed_query(id, "asking.handover.test"))?;
            let mut len = [0u8; 2];
            stream.read_exact(&mut len)?;
            stream.read_exact(&mut vec![0u8; usize::from(u16::from_be_bytes(len))])
        };
        ask(0).expect("the running generation did not answer over TCP");
        let (stop, answered) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(1)),
        );
        let thread = {
            let (stop, answered) = (stop.clone(), answered.clone());
            std::thread::spawn(move || {
                let mut id = 0u16;
                while !stop.load(Ordering::Acquire) {
                    id = id.wrapping_add(1);
                    if ask(id).is_err() {
                        break;
                    }
                    answered.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(PACE);
                }
            })
        };
        Self {
            stop,
            answered,
            thread,
        }
    }

    fn answered(&self) -> u64 {
        self.answered.load(Ordering::SeqCst)
    }

    fn ended(&self) -> bool {
        self.thread.is_finished()
    }

    fn close(self) -> u64 {
        self.stop.store(true, Ordering::Release);
        self.thread.join().unwrap();
        self.answered.load(Ordering::SeqCst)
    }
}

#[test]
fn a_failed_handoff_serves_again_before_its_connections_drain() {
    let _serial = one_at_a_time();
    let dns = free_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(dns, OLD_ANSWER, ""), None, None, old_shared);
    let asking = AskingConnection::open(dns);

    let new = start_successor(
        config(dns, NEW_ANSWER, ""),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until(
        "새 세대가 소켓을 넘겨받아 답해야 합니다",
        || crate::testing::ask_udp(dns, 1, "q1.handover.test") == Ok(NEW_ANSWER),
    );
    new.ask_to_stop();
    wait_until(
        "멈추라는 신호를 받은 새 세대는 끝나야 합니다",
        || new.is_finished(),
    );
    wait_until(
        "인계가 실패하면 이전 세대가 다시 답해야 합니다",
        || crate::testing::ask_udp(dns, 2, "q2.handover.test") == Ok(OLD_ANSWER),
    );
    let answered = asking.answered();
    wait_until(
        "이전 연결에 답하지도 끊지도 않습니다",
        || asking.ended() || asking.answered() >= answered + 3,
    );
    let drained = asking.ended();

    asking.close();
    assert!(new.join().is_err(), "the successor started");
    old.stop().expect("the running generation failed");
    assert!(
        !drained,
        "연결을 비운 뒤에야 다시 답했거나 다시 답하자마자 끊었습니다"
    );
}

#[test]
fn a_generation_closes_its_connections_before_its_successor_is_ready() {
    let _serial = one_at_a_time();
    let (upstream, asked, _release) = held_upstream(OLD_ANSWER);
    let dns = free_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let cfg = Config {
        upstream_urls: vec![format!("udp://{upstream}")],
        query_timeout_secs: 2 * WAIT.as_secs(),
        ..config(dns, OLD_ANSWER, "")
    };
    let old = Running::serving(cfg, None, None, old_shared);
    let mut client = send_tcp(dns, 1, "held.test").unwrap();
    asked.recv_timeout(WAIT).unwrap();

    let new = start_successor(
        config(dns, NEW_ANSWER, ""),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the running generation did not hand over", || {
        new.is_ready() || new.is_finished()
    });
    client.set_read_timeout(Some(DRAIN_IDLE / 10)).unwrap();
    let closed = matches!(client.read(&mut [0; 1]), Ok(0));
    old.join().expect("the running generation failed");
    new.stop().expect("the successor failed");
    assert!(closed, "연결을 남겨 두고 넘겼습니다");
}

#[test]
fn the_successor_counts_what_the_draining_connections_answer() {
    let _serial = one_at_a_time();
    let dir = ScratchDir::new();
    let counting = format!(
        "stats_file = \"{}\"\n",
        dir.join("stats.json")
            .display()
            .to_string()
            .replace('\\', "/")
    );
    let dns = free_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(dns, OLD_ANSWER, &counting), None, None, old_shared);
    let asking = AskingConnection::open(dns);

    let new_shared = crate::generation::ServeShared::default();
    let new = start_successor(
        config(dns, NEW_ANSWER, &counting),
        None,
        &old_links,
        new_shared.clone(),
    );
    wait_until("새 세대가 통계를 열어야 합니다", || {
        new_shared.metrics.lock_recover().is_some()
    });
    let (_, stats) = new_shared.metrics.lock_recover().clone().unwrap();
    wait_until(
        "실행 중인 세대가 통계를 넘겨야 합니다",
        || stats.metrics.snapshot().total > 0,
    );
    wait_until("실행 중인 세대는 연결을 닫아야 합니다", || asking.ended());
    let answered = asking.close();
    wait_until("통계를 넘긴 세대는 끝나야 합니다", || {
        old.is_finished()
    });
    old.join().expect("the running generation failed");
    assert_eq!(
        stats.metrics.snapshot().total,
        answered,
        "인계하는 동안 이미 맺은 연결이 답한 질의도 새 세대가 세어야 합니다"
    );

    new.stop().expect("the successor failed");
}

#[test]
fn the_statistics_carry_over_to_the_successor() {
    let dir = ScratchDir::new();
    let stats_file = dir.join("stats.json");
    let path = |file: &std::path::Path| file.display().to_string().replace('\\', "/");
    let files = format!(
        "stats_file = \"{}\"\nquerylog_dir = \"{}\"\nquerylog_size = 100000\npersist_flush_secs = 1\n",
        path(&stats_file),
        path(&dir.join("querylog"))
    );
    let _serial = one_at_a_time();
    let dns = free_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(dns, OLD_ANSWER, &files), None, None, old_shared);
    let mut load = QueryLoad::start(dns, [OLD_ANSWER, NEW_ANSWER]);
    wait_until("the running generation did not save its statistics", || {
        std::fs::read_to_string(&stats_file).is_ok_and(|saved| !saved.contains("\"total\":\"0\""))
    });

    let new_shared = crate::generation::ServeShared::default();
    let new = start_successor(
        config(dns, NEW_ANSWER, &files),
        None,
        &old_links,
        new_shared.clone(),
    );
    wait_until("the running generation did not hand over", || {
        old.is_finished() || new.is_finished()
    });
    assert!(!new.is_finished(), "the successor ended");
    old.join().expect("the running generation failed");
    load.wait_for_more(NEW_ANSWER, "the successor did not answer");
    let unanswered = load.finish();
    assert!(
        unanswered.only_refused(),
        "queries went unanswered: {unanswered}"
    );
    let answered = (load.answered(OLD_ANSWER) + load.answered(NEW_ANSWER)) as u64;

    let (_, stats) = new_shared.metrics.lock_recover().clone().unwrap();
    wait_until(
        "the successor did not count every answered query once",
        || stats.metrics.snapshot().total == answered,
    );
    wait_until("the successor did not log every answered query", || {
        stats
            .recent(1)
            .first()
            .is_some_and(|event| event.id >= answered)
    });
    let ids: Vec<u64> = stats
        .recent(usize::MAX)
        .iter()
        .rev()
        .map(|event| event.id)
        .collect();
    assert!(
        ids.windows(2).all(|pair| pair[0] < pair[1]),
        "query log IDs do not ascend"
    );
    assert_eq!(ids.last(), Some(&answered), "query log IDs skip or repeat");
    stats.flush_persisted().unwrap();
    let saved = std::fs::read_to_string(&stats_file).unwrap();
    assert!(
        saved.contains(&format!("\"total\":\"{answered}\"")),
        "the successor did not save the merged totals"
    );

    new.stop().expect("the successor failed");
    // Windows refuses to delete the store's lock file until the store closes.
    stats
        .reconfigure_persist(onetdns_control::PersistOpts::default())
        .unwrap();
}

#[test]
fn the_upstream_statistics_carry_over_to_the_successor() {
    let dir = ScratchDir::new();
    let upstream = onetdns_core::test_sockets::upstream_answering(OLD_ANSWER);
    let _serial = one_at_a_time();
    let dns = free_addr();
    let text = format!(
        "listen = [\"{dns}\"]\nworkers = 2\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://{upstream}\"]\npersist_flush_secs = 1\n"
    );
    let config_path = dir.join(crate::CONFIG_FILE_NAME);
    std::fs::write(&config_path, &text).unwrap();
    let config = || Config::from_toml_str(&text).unwrap();
    let saved = onetdns_resolver::upstream::stats::upstream_stats_path(Some(&config_path)).unwrap();

    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(), None, Some(config_path.clone()), old_shared);
    let mut load = QueryLoad::start(dns, [OLD_ANSWER, NEW_ANSWER]);
    wait_until(
        "the running generation did not save its upstream statistics",
        || {
            onetdns_resolver::upstream::stats::load_upstream_stats(&saved)
                .iter()
                .any(|report| report.queries > 0)
        },
    );

    let new_shared = crate::generation::ServeShared::default();
    let new = start_successor(
        config(),
        Some(config_path.clone()),
        &old_links,
        new_shared.clone(),
    );
    wait_until("the running generation did not hand over", || {
        old.is_finished() || new.is_finished()
    });
    assert!(!new.is_finished(), "the successor ended");
    old.join().expect("the running generation failed");
    load.wait_for_more(OLD_ANSWER, "the successor did not answer");
    let unanswered = load.finish();
    assert!(
        unanswered.only_refused(),
        "queries went unanswered: {unanswered}"
    );
    let answered = load.answered(OLD_ANSWER) as u64;

    let forward = new_shared
        .console
        .lock_recover()
        .as_ref()
        .unwrap()
        .forward
        .forwarder()
        .unwrap();
    let reports = forward.stats();
    assert_eq!(reports.len(), 1);
    assert_eq!(
        (reports[0].queries, reports[0].ok, reports[0].fail),
        (answered, answered, 0),
        "forwarded queries counted (all, answered, failed)"
    );

    new.stop().expect("the successor failed");
}

fn http(control: SocketAddr, request: &str) -> String {
    use std::io::{Read, Write};
    let mut stream =
        std::net::TcpStream::connect_timeout(&control, Duration::from_secs(5)).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

fn stats_status(control: SocketAddr, cookie: &str) -> String {
    let response = http(
        control,
        &format!(
            "GET /v1/stats HTTP/1.1\r\nHost: {control}\r\nCookie: {cookie}\r\n\
             Connection: close\r\n\r\n"
        ),
    );
    response.lines().next().unwrap_or_default().to_string()
}

#[test]
fn a_signed_in_session_carries_over_to_the_successor() {
    const PASSWORD: &str = "handover-passphrase";
    /// PBKDF2 at the lowest accepted cost, as a debug build is slow.
    const PASSWORD_HASH: &str = "pbkdf2-sha256$100000$000102030405060708090a0b0c0d0e0f$\
        d342ca8060f543f59165684524a66a4a1db7b862b3661a9cb84632fa87479273";
    let _serial = one_at_a_time();
    let (dns, control) = (free_addr(), free_addr());
    let account = format!(
        "control_listen = \"{control}\"\n[[users]]\nname = \"alice\"\n\
         password_hash = \"{PASSWORD_HASH}\"\nrole = \"admin\"\n"
    );
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(dns, OLD_ANSWER, &account), None, None, old_shared);

    let body = format!("{{\"user\":\"alice\",\"password\":\"{PASSWORD}\"}}");
    let login = format!(
        "POST /v1/login HTTP/1.1\r\nHost: {control}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let response = http(control, &login);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let cookie = response
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "))
        .and_then(|cookie| cookie.split(';').next())
        .expect("no session cookie")
        .to_string();
    assert!(stats_status(control, &cookie).starts_with("HTTP/1.1 200"));

    let new = start_successor(
        config(dns, NEW_ANSWER, &account),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the running generation did not hand over", || {
        old.is_finished() || new.is_finished()
    });
    assert!(!new.is_finished(), "the successor ended");
    old.join().expect("the running generation failed");
    let status = stats_status(control, &cookie);
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "the successor did not keep the sign-in: {status}"
    );
    let forged = format!("{cookie}x");
    assert!(stats_status(control, &forged).starts_with("HTTP/1.1 401"));

    new.stop().expect("the successor failed");
}

#[test]
fn the_job_list_carries_over_to_the_successor() {
    let _serial = one_at_a_time();
    let dns = free_addr();
    let old_shared = crate::generation::ServeShared::default();
    let (old_links, old_jobs) = (old_shared.links.clone(), old_shared.jobs.clone());
    let old = Running::serving(config(dns, OLD_ANSWER, ""), None, None, old_shared);
    let done = old_jobs.create("refresh-lists").unwrap();
    old_jobs.finish(done, true, "block=10".to_string());
    let unfinished = old_jobs.create("update-check").unwrap();

    let new_shared = crate::generation::ServeShared::default();
    let new_jobs = new_shared.jobs.clone();
    let new = start_successor(config(dns, NEW_ANSWER, ""), None, &old_links, new_shared);
    wait_until("the running generation did not hand over", || {
        old.is_finished() || new.is_finished()
    });
    assert!(!new.is_finished(), "the successor ended");
    old.join().expect("the running generation failed");
    assert!(new_jobs
        .get_json(done)
        .is_some_and(|job| job.contains("\"status\":\"done\"")));
    assert!(new_jobs
        .get_json(unfinished)
        .is_some_and(|job| job.contains("\"status\":\"failed\"")));

    new.stop().expect("the successor failed");
}

fn ask_dot(
    dot: SocketAddr,
    session: Option<onetdns_tls::TlsSession>,
) -> (bool, Option<onetdns_tls::TlsSession>) {
    let mut socket = std::net::TcpStream::connect_timeout(&dot, Duration::from_secs(5)).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let client = onetdns_tls::ClientConfig {
        server_name: "localhost".to_string(),
        roots: None,
        insecure_verifier: Some(
            onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![b"dot".to_vec()],
        session,
        ..Default::default()
    };
    let mut conn = onetdns_tls::client_handshake(&mut socket, client).unwrap();
    conn.write_app(&mut socket, &framed_query(7, "dot.handover.test"))
        .unwrap();
    assert!(!conn.read_app(&mut socket).unwrap().is_empty());
    (conn.is_resumed(), conn.take_session())
}

#[test]
fn the_keys_clients_hold_carry_over_to_the_successor() {
    let dir = ScratchDir::new();
    let _serial = one_at_a_time();
    let (dns, dnscrypt, dot) = (free_addr(), free_addr(), free_addr());
    let text = format!(
        "listen = [\"{dns}\"]\nworkers = 2\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://192.0.2.1:53\"]\nblock_rules = [\"||handover.test^\"]\n\
         listen_dot = [\"{dot}\"]\ntls_self_signed_host = \"localhost\"\n\
         listen_dnscrypt = [\"{dnscrypt}\"]\n"
    );
    let config_path = dir.join(crate::CONFIG_FILE_NAME);
    std::fs::write(&config_path, &text).unwrap();
    let config = || Config::from_toml_str(&text).unwrap();
    let provider_name = config().dnscrypt_provider_name;

    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(), None, Some(config_path.clone()), old_shared);
    let (resumed, ticket) = ask_dot(dot, None);
    assert!(!resumed);
    let ticket = ticket.expect("the running generation sent no ticket");
    let served = crate::testing::dnscrypt_resolver_key(dnscrypt, &provider_name);

    let new = start_successor(
        config(),
        Some(config_path.clone()),
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the running generation did not hand over", || {
        old.is_finished() || new.is_finished()
    });
    assert!(!new.is_finished(), "the successor ended");
    old.join().expect("the running generation failed");
    assert!(
        ask_dot(dot, Some(ticket)).0,
        "the successor did not resume the ticket"
    );
    assert_eq!(
        crate::testing::dnscrypt_resolver_key(dnscrypt, &provider_name),
        served,
        "the successor serves another resolver key"
    );

    new.stop().expect("the successor failed");
}
