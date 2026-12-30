use super::*;
use crate::generation::testing::Running;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::free_addr;
use testing::link;

#[test]
fn takes_only_the_matching_role_address_and_kind() {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let tcp_addr = tcp.local_addr().unwrap();
    let mut pool = SocketPool::default();
    pool.put(SocketRole::Do53, udp_addr, ListeningSocket::Udp(udp));
    pool.put(SocketRole::Dot, tcp_addr, ListeningSocket::Tcp(tcp));

    assert!(pool.take_tcp(SocketRole::Do53, udp_addr).is_empty());
    assert!(pool.take_udp(SocketRole::Doq, udp_addr).is_empty());
    assert_eq!(pool.take_udp(SocketRole::Do53, udp_addr).len(), 1);
    assert!(pool.take_udp(SocketRole::Do53, udp_addr).is_empty());
    assert!(!pool.is_empty());
    assert_eq!(pool.take_tcp(SocketRole::Dot, tcp_addr).len(), 1);
    assert!(pool.is_empty());
}

#[test]
fn an_offer_stands_until_it_is_taken() {
    let links = Links::default();
    assert!(!links.offered().is_raised());
    links.offer(link().0);
    assert!(links.offered().is_raised());
    assert!(links.take_successor().is_some());
    assert!(!links.offered().is_raised());
}

#[test]
fn a_wait_ends_with_the_message_the_deadline_the_abort_or_the_other_side_leaving() {
    let never = || false;
    let (successor, predecessor) = link();
    successor
        .send(FromPredecessor::Released(Carried::default()))
        .unwrap();
    assert!(matches!(
        predecessor.recv(Instant::now() + Duration::from_secs(5), &never),
        Ok(FromPredecessor::Released(_))
    ));

    let started = Instant::now();
    assert_eq!(
        successor
            .recv(Instant::now() + Duration::from_millis(50), &never)
            .unwrap_err(),
        LinkError::TimedOut
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(
        successor
            .recv(Instant::now() + Duration::from_secs(5), &|| true)
            .unwrap_err(),
        LinkError::Aborted
    );

    drop(predecessor);
    assert_eq!(
        successor
            .recv(Instant::now() + Duration::from_secs(5), &never)
            .unwrap_err(),
        LinkError::Gone
    );
    assert_eq!(
        successor
            .send(FromPredecessor::Released(Carried::default()))
            .unwrap_err(),
        LinkError::Gone
    );
}

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::testing::{wait_until, QueryLoad};

const OLD_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const NEW_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// Answers names under handover.test with `answer` on `dns`.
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

/// Starts a successor of the generation that owns `links`.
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

/// The pause between the questions of an `AskingConnection`.
const PACE: Duration = Duration::from_millis(10);

/// The tests that put a generation under load run one at a time, so the load of one does not slow
/// another past its deadlines.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock_recover()
}

#[test]
/// A successor started in the same process takes over the running generation while clients keep
/// asking over UDP and TCP. Every query is answered, the successor answers in the end, and the
/// running generation returns once the successor is ready.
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
/// The successor takes the sockets, then fails to start what only one process may run. The
/// running generation serves again, and no query goes unanswered on the way there and back.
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

/// One TCP connection asking until closed, so the generation that accepted it has a busy
/// connection to drain.
struct AskingConnection {
    stop: Arc<AtomicBool>,
    /// Ends with how many answers the connection got.
    thread: std::thread::JoinHandle<u64>,
}

impl AskingConnection {
    fn open(dns: SocketAddr) -> Self {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(dns).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut ask = move |id: u16| -> std::io::Result<()> {
            let wire = crate::testing::query(id, "asking.handover.test");
            let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&wire);
            stream.write_all(&framed)?;
            let mut len = [0u8; 2];
            stream.read_exact(&mut len)?;
            stream.read_exact(&mut vec![0u8; usize::from(u16::from_be_bytes(len))])
        };
        ask(0).expect("the running generation did not answer over TCP");
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut answered = 1;
                let mut id = 0u16;
                while !stop.load(Ordering::Acquire) {
                    id = id.wrapping_add(1);
                    if ask(id).is_err() {
                        break;
                    }
                    answered += 1;
                    std::thread::sleep(PACE);
                }
                answered
            })
        };
        Self { stop, thread }
    }

    /// Whether the connection ended on its own, before `close`.
    fn ended(&self) -> bool {
        self.thread.is_finished()
    }

    /// How many answers the connection got.
    fn close(self) -> u64 {
        self.stop.store(true, Ordering::Release);
        self.thread.join().unwrap()
    }
}

#[test]
/// The successor ends while the running generation waits for its connections to drain. The
/// running generation listens again at once, so a busy connection does not leave UDP unanswered
/// for the rest of the drain.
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
    // Once the successor reads the sockets, the running generation drains the busy connection.
    wait_until(
        "새 세대가 소켓을 넘겨받아 답해야 합니다",
        || crate::testing::ask_udp(dns, 1, "q1.handover.test") == Ok(NEW_ANSWER),
    );
    new.ask_to_stop();
    wait_until(
        "멈추라는 신호를 받은 새 세대는 끝나야 합니다",
        || new.is_finished(),
    );
    let asked = Instant::now();
    let answer = crate::testing::ask_udp(dns, 2, "q2.handover.test");
    let waited = asked.elapsed();

    asking.close();
    assert!(new.join().is_err(), "the successor started");
    old.stop().expect("the running generation failed");
    assert_eq!(answer, Ok(OLD_ANSWER));
    assert!(
        waited < onetdns_core::tcp::DRAIN_LIMIT / 2,
        "the running generation answered only after {waited:?}"
    );
}

#[test]
/// A connection the running generation accepted goes on answering during the handoff. The running
/// generation hands its statistics over only once that connection has ended, so the successor
/// counts those answers too.
fn the_successor_counts_what_the_draining_connections_answer() {
    let _serial = one_at_a_time();
    // Without a statistics file or a management listener nothing is counted.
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
    // Nothing asks the successor, so what it counts is what the running generation handed over.
    wait_until(
        "실행 중인 세대가 통계를 넘겨야 합니다",
        || stats.metrics.snapshot().total > 0,
    );
    // The running generation closes the connection before it hands the statistics over. Had they
    // left first, the connection would go on answering uncounted until it closed.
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
/// The successor goes on from what the running generation counted: every answered query is
/// counted once, the query log IDs run on in one ascending sequence, and the successor saves the
/// merged totals.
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
    // A successor that also loaded the saved statistics would count them twice; make sure there
    // are some.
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
    // Workers count a query as they record it; the log gets it when the collector drains them.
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
/// The successor starts from the upstream statistics the running generation saved, then adds
/// what it observed after saving them: every forwarded query is counted once.
fn the_upstream_statistics_carry_over_to_the_successor() {
    let dir = ScratchDir::new();
    let upstream = crate::testing::upstream_answering(OLD_ANSWER);
    let _serial = one_at_a_time();
    let dns = free_addr();
    let text = format!(
        "listen = [\"{dns}\"]\nworkers = 2\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://{upstream}\"]\npersist_flush_secs = 1\n"
    );
    let config_path = dir.join(crate::CONFIG_FILE_NAME);
    std::fs::write(&config_path, &text).unwrap();
    let config = || Config::from_toml_str(&text).unwrap();
    let saved = crate::resolver::upstream::stats::upstream_stats_path(Some(&config_path)).unwrap();

    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = Running::serving(config(), None, Some(config_path.clone()), old_shared);
    let mut load = QueryLoad::start(dns, [OLD_ANSWER, NEW_ANSWER]);
    // A successor that added the whole handed-over state on top of its seed would count the
    // saved queries twice; make sure there are some.
    wait_until(
        "the running generation did not save its upstream statistics",
        || {
            crate::resolver::upstream::stats::load_upstream_stats(&saved)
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
    // Both forward to the same upstream; only the successor answers from here on.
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
        .upstreams
        .lock_recover()
        .clone()
        .unwrap();
    let reports = forward.snapshot();
    assert_eq!(reports.len(), 1);
    assert_eq!(
        (reports[0].queries, reports[0].ok, reports[0].fail),
        (answered, answered, 0),
        "forwarded queries counted (all, answered, failed)"
    );

    new.stop().expect("the successor failed");
}

/// Sends one request to the management API and returns the whole response.
fn http(control: SocketAddr, request: &str) -> String {
    use std::io::{Read, Write};
    let mut stream =
        std::net::TcpStream::connect_timeout(&control, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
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
/// A dashboard sign-in made on the running generation still works on the successor, through the
/// management socket it took over.
fn a_signed_in_session_carries_over_to_the_successor() {
    const PASSWORD: &str = "handover-passphrase";
    /// PBKDF2 at the lowest accepted cost, so signing in does not take seconds in a debug build.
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
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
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
/// The successor lists the running generation's jobs under the same IDs. The one still running
/// stopped with the running generation and shows as failed.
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

/// One DoT query, resuming `session` when given. Returns whether it resumed and the session from
/// the newest ticket the server sent.
fn ask_dot(
    dot: SocketAddr,
    session: Option<onetdns_tls::TlsSession>,
) -> (bool, Option<onetdns_tls::TlsSession>) {
    let mut socket = std::net::TcpStream::connect_timeout(&dot, Duration::from_secs(5)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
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
    let wire = crate::testing::query(7, "dot.handover.test");
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    conn.write_app(&mut socket, &framed).unwrap();
    assert!(!conn.read_app(&mut socket).unwrap().is_empty());
    (conn.is_resumed(), conn.take_session())
}

#[test]
/// A DoT client resumes on the successor with a ticket the running generation issued, and the
/// DNSCrypt certificate the successor serves names the same resolver key.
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

/// A part that fails its first `failures` starts, and how often it was started.
fn part(
    failures: usize,
) -> (
    RestartSlot,
    RestartHook,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = starts.clone();
    let hook: RestartHook = Arc::new(move |_: &Config| {
        if counted.fetch_add(1, Ordering::SeqCst) < failures {
            Err("the port is still held".to_string())
        } else {
            Ok(())
        }
    });
    (Arc::default(), hook, starts)
}

/// Makes the stalled parts due now, and returns how long their try waited.
fn due_now(exclusive: &Exclusive) -> Duration {
    let mut stalled = exclusive.stalled.lock_recover();
    let waiting = stalled.as_mut().expect("다시 시도할 기능이 없습니다");
    waiting.due = Instant::now();
    waiting.wait
}

#[test]
fn a_failed_handoff_restarts_every_exclusive_part_and_retries_the_failed_ones() {
    let mut exclusive = Exclusive::new(GenerationJobs::new(Default::default()), true);
    let (failing, hook, failing_starts) = part(2);
    assert!(!exclusive.install_restart_only(&failing, hook));
    let (later, hook, later_starts) = part(0);
    assert!(!exclusive.install_restart_only(&later, hook));
    let runtime = SnapshotCell::from_pointee(Config::default());
    let starts = || failing_starts.load(Ordering::SeqCst);

    exclusive.restart(&runtime.load());
    assert_eq!(
        later_starts.load(Ordering::SeqCst),
        1,
        "앞 기능이 실패하자 뒤 기능을 다시 띄우지 않았습니다"
    );
    if let Some(waiting) = exclusive.stalled.lock_recover().as_mut() {
        waiting.due = Instant::now() + Duration::from_secs(3_600);
    }
    let wait = FIRST_RETRY;
    let next = exclusive.retry(&runtime).unwrap();
    assert!(next > Instant::now() + wait);
    assert_eq!(starts(), 1, "기다리는 시간이 지나기 전에 다시 시도했습니다");

    assert_eq!(due_now(&exclusive), wait);
    let applying = crate::config::runtime_config_update_lock().lock_recover();
    let put_off = exclusive.retry(&runtime).unwrap();
    assert!(Instant::now() < put_off && put_off <= Instant::now() + wait);
    assert_eq!(starts(), 1, "설정을 적용하는 중에 다시 시도했습니다");
    drop(applying);
    wait_until(
        "실패한 기능을 다시 시도하지 않았습니다",
        || {
            exclusive.retry(&runtime);
            starts() == 2
        },
    );
    assert_eq!(
        due_now(&exclusive),
        FIRST_RETRY * 2,
        "다시 실패한 기능의 기다림이 늘지 않았습니다"
    );
    wait_until(
        "한 번 더 실패한 기능을 다시 시도하지 않았습니다",
        || {
            exclusive.retry(&runtime);
            starts() == 3
        },
    );
    assert!(
        exclusive.stalled.lock_recover().is_none(),
        "다시 띄운 기능을 계속 다시 시도합니다"
    );
    assert_eq!(
        later_starts.load(Ordering::SeqCst),
        1,
        "이미 띄운 기능을 다시 시도했습니다"
    );
}
