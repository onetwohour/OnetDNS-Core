use super::*;

#[test]
fn takes_only_the_matching_role_address_and_kind() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

struct Running {
    thread: std::thread::JoinHandle<crate::error::BoxResult<bool>>,
    ready: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

fn start(
    cfg: Config,
    config_path: Option<PathBuf>,
    shared: crate::generation::ServeShared,
) -> Running {
    let ready = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let thread = {
        let (ready, stop) = (ready.clone(), stop.clone());
        std::thread::spawn(move || {
            crate::generation::serve(
                cfg,
                None,
                config_path,
                shared,
                Some(stop),
                Some(Box::new(move || ready.store(true, Ordering::SeqCst))),
            )
        })
    };
    Running {
        thread,
        ready,
        stop,
    }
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
    *links.successor.lock_recover() = Some(successor);
    start(cfg, config_path, shared)
}

fn wait_until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Each TCP query leaves a client port in TIME_WAIT for a minute or two; without a pause, a few
/// runs use up the machine's dynamic ports.
const PACE: Duration = Duration::from_millis(10);

/// The tests that put a generation under load run one at a time, so they neither pick the same
/// port nor add up their client ports.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock_recover()
}

/// Clients asking over UDP and TCP until stopped, counting who answered.
struct Load {
    stop: Arc<AtomicBool>,
    clients: Vec<std::thread::JoinHandle<()>>,
    failed_udp: Arc<AtomicUsize>,
    failed_tcp: Arc<AtomicUsize>,
    by_old: Arc<AtomicUsize>,
    by_new: Arc<AtomicUsize>,
}

impl Load {
    fn start(dns: SocketAddr) -> Self {
        use crate::listeners::tests::{ask_tcp, ask_udp};
        let stop = Arc::new(AtomicBool::new(false));
        let [failed_udp, failed_tcp, by_old, by_new] =
            std::array::from_fn(|_| Arc::new(AtomicUsize::new(0)));
        let clients = (0..4u16)
            .map(|client| {
                let (stop, by_old, by_new) = (stop.clone(), by_old.clone(), by_new.clone());
                let (failed_udp, failed_tcp) = (failed_udp.clone(), failed_tcp.clone());
                std::thread::spawn(move || {
                    let mut sent = 0u16;
                    while !stop.load(Ordering::Acquire) {
                        sent = sent.wrapping_add(1);
                        let id = client * 10_000 + sent % 10_000;
                        let name = format!("q{id}.handover.test");
                        let over_udp = sent % 2 == 0;
                        let answer = if over_udp {
                            ask_udp(dns, id, &name)
                        } else {
                            ask_tcp(dns, id, &name)
                        };
                        let counter = match answer {
                            Some(OLD_ANSWER) => &by_old,
                            Some(NEW_ANSWER) => &by_new,
                            _ if over_udp => &failed_udp,
                            _ => &failed_tcp,
                        };
                        counter.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(PACE);
                    }
                })
            })
            .collect();
        let load = Self {
            stop,
            clients,
            failed_udp,
            failed_tcp,
            by_old,
            by_new,
        };
        load.wait_for_more(&load.by_old, "the running generation did not answer");
        load
    }

    fn wait_for_more(&self, counter: &AtomicUsize, failure: &str) {
        let before = counter.load(Ordering::Relaxed);
        wait_until(failure, || counter.load(Ordering::Relaxed) > before);
    }

    /// Stops the clients; returns the failed UDP and TCP queries.
    fn finish(self) -> (usize, usize) {
        self.stop.store(true, Ordering::Release);
        for client in self.clients {
            client.join().unwrap();
        }
        (
            self.failed_udp.load(Ordering::Relaxed),
            self.failed_tcp.load(Ordering::Relaxed),
        )
    }
}

/// Free for both UDP and TCP, and released at once for the server to bind.
fn dns_addr() -> SocketAddr {
    crate::testing::tcp_udp_test_listeners().2
}

/// Each address is chosen while the ones before it are still held, so no two are the same.
fn distinct_addrs<const N: usize>() -> [SocketAddr; N] {
    let held: Vec<_> = (0..N)
        .map(|_| crate::testing::tcp_udp_test_listeners())
        .collect();
    std::array::from_fn(|i| held[i].2)
}

/// Starts a generation and waits until it serves.
fn start_serving(
    cfg: Config,
    config_path: Option<PathBuf>,
    shared: crate::generation::ServeShared,
) -> Running {
    let running = start(cfg, config_path, shared);
    wait_until("the running generation did not start", || {
        running.ready.load(Ordering::SeqCst) || running.thread.is_finished()
    });
    if running.thread.is_finished() {
        let ended = running.thread.join().unwrap();
        panic!("the running generation ended: {:?}", ended.err());
    }
    running
}

#[test]
/// A successor started in the same process takes over the running generation while clients keep
/// asking over UDP and TCP. Every query is answered, the successor answers in the end, and the
/// running generation returns once the successor is ready.
fn a_successor_takes_over_a_running_generation_without_dropping_queries() {
    let _serial = one_at_a_time();
    let dns = dns_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = start_serving(config(dns, OLD_ANSWER, ""), None, old_shared);
    let load = Load::start(dns);

    let new = start_successor(
        config(dns, NEW_ANSWER, ""),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the running generation did not hand over", || {
        old.thread.is_finished() || new.thread.is_finished()
    });
    assert!(!new.thread.is_finished(), "the successor ended");
    assert!(
        new.ready.load(Ordering::SeqCst),
        "the successor is not ready"
    );
    let reload = old
        .thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    assert!(
        !reload,
        "the running generation asked for a reload instead of ending"
    );
    load.wait_for_more(&load.by_new, "the successor did not answer");

    let failed = load.finish();
    new.stop.store(true, Ordering::SeqCst);
    new.thread.join().unwrap().expect("the successor failed");
    assert_eq!(failed, (0, 0), "queries went unanswered (UDP, TCP)");
}

#[test]
/// The successor takes the sockets, then fails to start what only one process may run. The
/// running generation serves again, and no query goes unanswered on the way there and back.
fn a_failed_successor_hands_the_service_back() {
    let _serial = one_at_a_time();
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let dns = dns_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = start_serving(config(dns, OLD_ANSWER, ""), None, old_shared);
    let load = Load::start(dns);

    let failing = format!("control_listen = \"{}\"\n", busy.local_addr().unwrap());
    let new = start_successor(
        config(dns, NEW_ANSWER, &failing),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the successor did not end", || new.thread.is_finished());
    assert!(new.thread.join().unwrap().is_err(), "the successor started");
    assert!(!old.thread.is_finished(), "the running generation ended");
    load.wait_for_more(&load.by_old, "the running generation did not serve again");

    let failed = load.finish();
    old.stop.store(true, Ordering::SeqCst);
    old.thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    assert_eq!(failed, (0, 0), "queries went unanswered (UDP, TCP)");
}

/// One TCP connection asking until closed, so the generation that accepted it has a busy
/// connection to drain.
struct AskingConnection {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl AskingConnection {
    fn open(dns: SocketAddr) -> Self {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(dns).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut ask = move |id: u16| -> std::io::Result<()> {
            let wire = crate::listeners::tests::query(id, "asking.handover.test");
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
                let mut id = 0u16;
                while !stop.load(Ordering::Acquire) {
                    id = id.wrapping_add(1);
                    if ask(id).is_err() {
                        break;
                    }
                    std::thread::sleep(PACE);
                }
            })
        };
        Self { stop, thread }
    }

    fn close(self) {
        self.stop.store(true, Ordering::Release);
        self.thread.join().unwrap();
    }
}

#[test]
/// When the handoff fails, the running generation listens again before the connections it is
/// draining end, so a busy one does not leave UDP unanswered meanwhile.
fn a_failed_handoff_serves_again_before_its_connections_drain() {
    let _serial = one_at_a_time();
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let dns = dns_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = start_serving(config(dns, OLD_ANSWER, ""), None, old_shared);
    let asking = AskingConnection::open(dns);

    let failing = format!("control_listen = \"{}\"\n", busy.local_addr().unwrap());
    let new = start_successor(
        config(dns, NEW_ANSWER, &failing),
        None,
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the successor did not end", || new.thread.is_finished());
    let asked = Instant::now();
    let answer = crate::listeners::tests::ask_udp(dns, 1, "q1.handover.test");
    let waited = asked.elapsed();

    asking.close();
    assert!(new.thread.join().unwrap().is_err(), "the successor started");
    old.stop.store(true, Ordering::SeqCst);
    old.thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    assert_eq!(answer, Some(OLD_ANSWER));
    assert!(
        waited < onetdns_core::tcp::DRAIN_LIMIT / 2,
        "the running generation answered only after {waited:?}"
    );
}

#[test]
/// The successor goes on from what the running generation counted: every answered query is
/// counted once, the query log IDs run on in one ascending sequence, and the successor saves the
/// merged totals.
fn the_statistics_carry_over_to_the_successor() {
    let dir = std::env::temp_dir().join(format!(
        "onetdns-handoff-stats-{}-{}",
        std::process::id(),
        onetdns_core::unix_now()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let stats_file = dir.join("stats.json");
    let path = |file: &std::path::Path| file.display().to_string().replace('\\', "/");
    let files = format!(
        "stats_file = \"{}\"\nquerylog_file = \"{}\"\nquerylog_size = 100000\npersist_flush_secs = 1\n",
        path(&stats_file),
        path(&dir.join("querylog.jsonl"))
    );
    let _serial = one_at_a_time();
    let dns = dns_addr();
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = start_serving(config(dns, OLD_ANSWER, &files), None, old_shared);
    let load = Load::start(dns);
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
        old.thread.is_finished() || new.thread.is_finished()
    });
    assert!(!new.thread.is_finished(), "the successor ended");
    old.thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    load.wait_for_more(&load.by_new, "the successor did not answer");
    let (by_old, by_new) = (load.by_old.clone(), load.by_new.clone());
    assert_eq!(load.finish(), (0, 0), "queries went unanswered (UDP, TCP)");
    let answered = (by_old.load(Ordering::Relaxed) + by_new.load(Ordering::Relaxed)) as u64;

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

    new.stop.store(true, Ordering::SeqCst);
    new.thread.join().unwrap().expect("the successor failed");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
/// The successor starts from the upstream statistics the running generation saved, then adds
/// what it observed after saving them: every forwarded query is counted once.
fn the_upstream_statistics_carry_over_to_the_successor() {
    let dir = std::env::temp_dir().join(format!(
        "onetdns-handoff-upstreams-{}-{}",
        std::process::id(),
        onetdns_core::unix_now()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let upstream = crate::listeners::tests::upstream_answering(OLD_ANSWER);
    let _serial = one_at_a_time();
    let dns = dns_addr();
    let text = format!(
        "listen = [\"{dns}\"]\nworkers = 2\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://{upstream}\"]\npersist_flush_secs = 1\n"
    );
    let config_path = dir.join(crate::CONFIG_FILE_NAME);
    std::fs::write(&config_path, &text).unwrap();
    let config = || Config::from_toml_str(&text).unwrap();
    let saved = crate::upstream_stats::upstream_stats_path(Some(&config_path)).unwrap();

    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = start_serving(config(), Some(config_path.clone()), old_shared);
    let load = Load::start(dns);
    // A successor that added the whole handed-over state on top of its seed would count the
    // saved queries twice; make sure there are some.
    wait_until(
        "the running generation did not save its upstream statistics",
        || {
            crate::upstream_stats::load_upstream_stats(&saved)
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
        old.thread.is_finished() || new.thread.is_finished()
    });
    assert!(!new.thread.is_finished(), "the successor ended");
    old.thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    // Both forward to the same upstream; only the successor answers from here on.
    load.wait_for_more(&load.by_old, "the successor did not answer");
    let answered = load.by_old.clone();
    assert_eq!(load.finish(), (0, 0), "queries went unanswered (UDP, TCP)");
    let answered = answered.load(Ordering::Relaxed) as u64;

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

    new.stop.store(true, Ordering::SeqCst);
    new.thread.join().unwrap().expect("the successor failed");
    let _ = std::fs::remove_dir_all(dir);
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
    let [dns, control] = distinct_addrs();
    let account = format!(
        "control_listen = \"{control}\"\n[[users]]\nname = \"alice\"\n\
         password_hash = \"{PASSWORD_HASH}\"\nrole = \"admin\"\n"
    );
    let old_shared = crate::generation::ServeShared::default();
    let old_links = old_shared.links.clone();
    let old = start_serving(config(dns, OLD_ANSWER, &account), None, old_shared);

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
        old.thread.is_finished() || new.thread.is_finished()
    });
    assert!(!new.thread.is_finished(), "the successor ended");
    old.thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    let status = stats_status(control, &cookie);
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "the successor did not keep the sign-in: {status}"
    );
    let forged = format!("{cookie}x");
    assert!(stats_status(control, &forged).starts_with("HTTP/1.1 401"));

    new.stop.store(true, Ordering::SeqCst);
    new.thread.join().unwrap().expect("the successor failed");
}

#[test]
/// The successor lists the running generation's jobs under the same IDs. The one still running
/// stopped with the running generation and shows as failed.
fn the_job_list_carries_over_to_the_successor() {
    let _serial = one_at_a_time();
    let dns = dns_addr();
    let old_shared = crate::generation::ServeShared::default();
    let (old_links, old_jobs) = (old_shared.links.clone(), old_shared.jobs.clone());
    let old = start_serving(config(dns, OLD_ANSWER, ""), None, old_shared);
    let done = old_jobs.create("refresh-lists").unwrap();
    old_jobs.finish(done, true, "block=10".to_string());
    let unfinished = old_jobs.create("update-check").unwrap();

    let new_shared = crate::generation::ServeShared::default();
    let new_jobs = new_shared.jobs.clone();
    let new = start_successor(config(dns, NEW_ANSWER, ""), None, &old_links, new_shared);
    wait_until("the running generation did not hand over", || {
        old.thread.is_finished() || new.thread.is_finished()
    });
    assert!(!new.thread.is_finished(), "the successor ended");
    old.thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    assert!(new_jobs
        .get_json(done)
        .is_some_and(|job| job.contains("\"status\":\"done\"")));
    assert!(new_jobs
        .get_json(unfinished)
        .is_some_and(|job| job.contains("\"status\":\"failed\"")));

    new.stop.store(true, Ordering::SeqCst);
    new.thread.join().unwrap().expect("the successor failed");
}

/// One DoT query, resuming `session` when given. Returns whether it resumed and the tickets the
/// server sent.
fn ask_dot(
    dot: SocketAddr,
    session: Option<onetdns_tls::TlsSession>,
) -> (bool, Vec<onetdns_tls::TlsSession>) {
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
    let mut conn = onetdns_tls::client_handshake(&mut socket, &client).unwrap();
    let wire = crate::listeners::tests::query(7, "dot.handover.test");
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    conn.write_app(&mut socket, &framed).unwrap();
    assert!(!conn.read_app(&mut socket).unwrap().is_empty());
    (conn.is_resumed(), conn.take_sessions())
}

#[test]
/// A DoT client resumes on the successor with a ticket the running generation issued, and the
/// DNSCrypt certificate the successor serves names the same resolver key.
fn the_keys_clients_hold_carry_over_to_the_successor() {
    let dir = std::env::temp_dir().join(format!(
        "onetdns-handoff-keys-{}-{}",
        std::process::id(),
        onetdns_core::unix_now()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let _serial = one_at_a_time();
    let [dns, dnscrypt, dot] = distinct_addrs();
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
    let old = start_serving(config(), Some(config_path.clone()), old_shared);
    let (resumed, mut tickets) = ask_dot(dot, None);
    assert!(!resumed);
    let ticket = tickets
        .pop()
        .expect("the running generation sent no ticket");
    let served = crate::listeners::tests::dnscrypt_resolver_key(dnscrypt, &provider_name);

    let new = start_successor(
        config(),
        Some(config_path.clone()),
        &old_links,
        crate::generation::ServeShared::default(),
    );
    wait_until("the running generation did not hand over", || {
        old.thread.is_finished() || new.thread.is_finished()
    });
    assert!(!new.thread.is_finished(), "the successor ended");
    old.thread
        .join()
        .unwrap()
        .expect("the running generation failed");
    assert!(
        ask_dot(dot, Some(ticket)).0,
        "the successor did not resume the ticket"
    );
    assert_eq!(
        crate::listeners::tests::dnscrypt_resolver_key(dnscrypt, &provider_name),
        served,
        "the successor serves another resolver key"
    );

    new.stop.store(true, Ordering::SeqCst);
    new.thread.join().unwrap().expect("the successor failed");
    let _ = std::fs::remove_dir_all(dir);
}
