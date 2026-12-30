use super::*;
use std::collections::HashSet;
use std::hash::BuildHasher;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use onetdns_core::test_sockets::free_addr;
use onetdns_proto::RData;

use crate::testing::quic::{quic_upstream, Act, Arrival, QuicUpstream};
use crate::testing::tls::{dot_upstream, Script};
use crate::testing::{answer_for, query};

const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

fn status(key: Key) -> Option<Status> {
    memory_of(key.0.ip()).status.peek(&ByServer(key)).copied()
}

#[test]
fn a_probe_past_the_cap_leaves_the_server_free_to_probe() {
    static FULL: AtomicUsize = AtomicUsize::new(MAX_PROBES);
    static FREE: AtomicUsize = AtomicUsize::new(0);
    let keys = OpportunisticEncryption::default().keys(IpAddr::from([192, 0, 2, 9]));

    assert!(ProbeSlot::claim(keys, &FULL).is_none());
    assert_eq!(
        status(keys[0]),
        None,
        "자리가 없어 묻지 않은 서버를 조사 중으로 남기면 다시는 조사하지 않습니다"
    );

    let slot = ProbeSlot::claim(keys, &FREE).expect("a free slot");
    assert_eq!(status(keys[0]), Some(Status::Probing));
    drop(slot);
    assert_eq!(status(keys[0]), None);
    assert_eq!(FREE.load(Ordering::Relaxed), 0);
}

fn ask(route: EncryptedRoute, name: &str) -> Result<Message, ForwardError> {
    let request = query(name);
    let deadline = Instant::now() + Duration::from_secs(30);
    crate::AuthorityExchange::encrypted(route, &request, deadline)?.run(&request)
}

fn ask_doq(endpoint: SocketAddr, name: &str) -> Result<Message, ForwardError> {
    let encryption = Encryption::Doq;
    ask(
        EncryptedRoute {
            endpoint,
            encryption,
        },
        name,
    )
}

/// A closed UDP port reports nothing on Windows, so a probe reaches DoT only once DoQ has
/// timed out.
const PROBED: Duration = Duration::from_secs(10);

fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + limit;
    while Instant::now() < until {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    done()
}

/// Its certificate names no address the client knows, so a handshake that completes proves
/// nothing was checked.
fn doq_server(act: impl FnMut(&Message, &Arrival) -> Act + Send + 'static) -> QuicUpstream {
    quic_upstream(b"doq", "unrelated.test", act)
}

fn answer(query: &Message, _: &Arrival) -> Act {
    Act::Answer(answer_for(query, ANSWER))
}

#[test]
fn memory_keeps_answers_for_persistence_and_failures_for_damping() {
    let server = SocketAddr::from(([192, 0, 2, 1], 853));
    let doq = (server, Encryption::Doq);
    let dot = (server, Encryption::Dot);
    let keys = [doq, dot];
    let hasher = RandomState::new();
    let hash = hasher.hash_one(server.ip());
    let mut memory = Memory::with_hasher(8, &hasher);
    let start = Instant::now();

    assert_eq!(memory.claim_probe(hash, keys, start), Some(doq));
    assert_eq!(
        memory.claim_probe(hash, keys, start),
        None,
        "one probe at a time"
    );
    memory.record(doq, Outcome::Failed, start);
    assert_eq!(memory.route(hash, keys, start), None);
    assert_eq!(
        memory.claim_probe(hash, keys, start),
        Some(dot),
        "DoQ is damped"
    );
    memory.record(dot, Outcome::Answered, start);
    assert_eq!(memory.route(hash, keys, start), Some(dot));
    assert_eq!(
        memory.claim_probe(hash, keys, start + DAMPING),
        None,
        "nothing is probed while DoT answers"
    );

    let later = start + PERSISTENCE;
    assert_eq!(
        memory.route(hash, keys, later),
        None,
        "the answer is too old"
    );
    assert_eq!(
        memory.claim_probe(hash, keys, later),
        Some(doq),
        "DoQ is probed again"
    );
}

#[test]
fn encrypted_servers_name_each_server_once() {
    let server = SocketAddr::from(([192, 0, 2, 5], 853));
    {
        let mut memory = memory_of(server.ip());
        let now = Instant::now();
        memory.record((server, Encryption::Doq), Outcome::Answered, now);
        memory.record((server, Encryption::Dot), Outcome::Answered, now);
    }
    let listed: Vec<_> = encrypted_servers()
        .into_iter()
        .filter(|(ip, _)| *ip == server.ip())
        .collect();
    assert_eq!(
        listed,
        [(server.ip(), Encryption::Doq)],
        "queries go over DoQ when both answer"
    );
}

#[test]
fn a_short_timeout_drops_a_success_but_not_a_failure_or_a_probe() {
    let dot = (SocketAddr::from(([192, 0, 2, 2], 853)), Encryption::Dot);
    let doq = (dot.0, Encryption::Doq);
    let hasher = RandomState::new();
    let hash = hasher.hash_one(dot.0.ip());
    let mut memory = Memory::with_hasher(8, &hasher);
    let now = Instant::now();

    memory.record(dot, Outcome::Answered, now);
    memory.record(dot, Outcome::CutShort, now);
    assert_eq!(memory.status.peek(&ByServer(dot)), None);

    memory.record(dot, Outcome::Failed, now);
    memory.record(dot, Outcome::CutShort, now);
    assert_eq!(
        memory.status.peek(&ByServer(dot)),
        Some(&Status::Failed(now))
    );

    assert_eq!(memory.claim_probe(hash, [dot, doq], now), Some(doq));
    memory.record(doq, Outcome::CutShort, now);
    assert_eq!(memory.status.peek(&ByServer(doq)), Some(&Status::Probing));
    memory.release(doq);
    assert_eq!(memory.status.peek(&ByServer(doq)), None);
}

#[test]
fn a_server_offering_only_dot_is_asked_over_it_after_one_probe() {
    let upstream = dot_upstream(ANSWER, Script::Each);
    let endpoint = upstream.addr;
    let doq_port = free_addr().port();
    let encryption = OpportunisticEncryption::with_ports(endpoint.port(), doq_port);
    let server = endpoint.ip();
    assert_eq!(encryption.route(server), None);

    encryption.probe(server, &query("probe.test"));
    assert!(wait_until(PROBED, || encryption.route(server).is_some()));
    let route = encryption.route(server).unwrap();
    assert_eq!(
        route,
        EncryptedRoute {
            endpoint,
            encryption: Encryption::Dot
        }
    );
    assert!(matches!(
        status((SocketAddr::new(server, doq_port), Encryption::Doq)),
        Some(Status::Failed(_))
    ));

    let started = Instant::now();
    let response = ask(route, "next.test").unwrap();
    assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "DoT로 온 답이 기다리던 스레드를 깨우지 않았습니다"
    );
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "the query reuses the probe's connection"
    );
}

#[test]
fn a_server_offering_doq_is_asked_over_it_before_dot_is_tried() {
    let upstream = doq_server(answer);
    let endpoint = upstream.addr;
    let dot_port = free_addr().port();
    let encryption = OpportunisticEncryption::with_ports(dot_port, endpoint.port());
    let server = endpoint.ip();

    encryption.probe(server, &query("probe.test"));
    assert!(wait_until(Duration::from_secs(5), || encryption
        .route(server)
        .is_some()));
    let route = encryption.route(server).unwrap();
    assert_eq!(route.encryption, Encryption::Doq);
    assert_eq!(
        status((SocketAddr::new(server, dot_port), Encryption::Dot)),
        None
    );

    let response = ask(route, "next.test").unwrap();
    assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 1);
}

#[test]
/// The probe's handshake leaves a ticket; once its connection is gone, the next query resumes
/// and goes out as early data the server accepts.
fn a_new_doq_connection_resumes_with_the_query_in_early_data() {
    let early = Arc::new(AtomicUsize::new(0));
    let counted = early.clone();
    let upstream = doq_server(move |query, arrival| {
        counted.fetch_add(usize::from(arrival.early), Ordering::Relaxed);
        answer(query, arrival)
    });
    let endpoint = upstream.addr;
    let encryption = OpportunisticEncryption::with_ports(free_addr().port(), endpoint.port());
    let server = endpoint.ip();
    encryption.probe(server, &query("probe.test"));
    assert!(wait_until(Duration::from_secs(5), || encryption
        .route(server)
        .is_some()));
    let route = encryption.route(server).unwrap();
    let pooled = (
        crate::connect::outgoing_bind(endpoint),
        endpoint,
        Encryption::Doq,
    );
    drop(pool().take(&pooled));

    let response = ask(route, "resumed.test").unwrap();
    assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
    assert_eq!(early.load(Ordering::Relaxed), 1);
}

#[test]
fn a_doq_connection_is_kept_before_its_answer_is_recorded() {
    let upstream = doq_server(answer);
    let endpoint = upstream.addr;
    let kept = (
        crate::connect::outgoing_bind(endpoint),
        endpoint,
        Encryption::Doq,
    );
    let unrecorded = memory_of(endpoint.ip());
    let asking = thread::spawn(move || ask_doq(endpoint, "kept.test"));
    assert!(
        wait_until(Duration::from_secs(5), || pool().take(&kept).is_some()),
        "답했다는 기록을 보고 온 질의가 연결을 새로 엽니다"
    );
    drop(unrecorded);
    asking.join().unwrap().unwrap();
}

#[test]
fn tickets_hold_no_more_than_their_bytes() {
    let bytes = 4 << 20;
    let mut tickets = Tickets::new(bytes);
    let largest = TlsSession {
        server_name: String::new(),
        suite: 0,
        psk: Vec::new(),
        ticket: vec![0; usize::from(u16::MAX)],
        lifetime_secs: 3600,
        age_add: 0,
        max_early_data: 0,
        alpn: None,
        server_transport_params: vec![0; usize::from(u16::MAX)],
        obtained_at_ms: onetdns_core::unix_now_ms(),
    };
    let servers = u8::try_from(2 * bytes / (TICKETS_PER_SERVER * largest.footprint())).unwrap();
    for server in 0..servers {
        for _ in 0..TICKETS_PER_SERVER {
            tickets.keep(([192, 0, 2, server], 853).into(), largest.clone());
        }
    }
    let held: usize = tickets
        .0
        .iter()
        .flat_map(|(_, stack)| stack)
        .map(TlsSession::footprint)
        .sum();
    assert!(held > 0, "티켓을 하나도 쥐지 않았습니다");
    assert!(
        held <= bytes,
        "티켓이 받은 바이트보다 많이 쥐었습니다: {held} > {bytes}"
    );
}

#[test]
fn statuses_and_tickets_take_their_parts() {
    let part = server_table_bytes();
    let entry = BoundedMap::<ByServer, Status>::ENTRY_BYTES;
    let statuses = entry
        * memory()
            .each()
            .map(|shard| shard.status.cap())
            .sum::<usize>();
    assert!(
        statuses <= part && statuses + entry > part,
        "상태가 제 몫을 쓰지 않습니다: {statuses} / {part}"
    );
    let lightest = Tickets::PLACE + std::mem::size_of::<TlsSession>();
    assert_eq!(
        tickets().0.cap(),
        part / lightest,
        "티켓이 제 몫을 쓰지 않습니다"
    );
}

#[test]
fn an_answered_doq_exchange_keeps_its_connection_for_the_next() {
    let upstream = doq_server(answer);
    let endpoint = upstream.addr;
    for name in ["doq-here.test", "doq-kept.test"] {
        let response = ask_doq(endpoint, name).expect("DoQ로 답을 받아야 합니다");
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
    }
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "답을 받은 연결을 다음 질의에 쓰지 않았습니다"
    );
    assert!(matches!(
        status((endpoint, Encryption::Doq)),
        Some(Status::Answered(_))
    ));
}

#[test]
fn a_doq_exchange_leaves_a_silent_kept_connection_before_its_deadline() {
    let mut answered = HashSet::new();
    let upstream = doq_server(move |query, arrival| {
        if answered.insert(arrival.connection) {
            answer(query, arrival)
        } else {
            Act::Hold
        }
    });
    let endpoint = upstream.addr;
    ask_doq(endpoint, "first.test").expect("첫 질의");
    let started = Instant::now();
    ask_doq(endpoint, "second.test").expect("답하지 않는 연결을 버리고 새 연결로 물어야 합니다");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "이어 둔 연결의 침묵 한도에 깨어나지 않고 질의 기한까지 기다렸습니다"
    );
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
}

#[test]
/// Whether the server would have answered is unknown, so nothing is recorded; the resolver
/// reports a query that outlasted its patience instead.
fn a_dropped_doq_query_records_nothing_and_an_outlasted_one_drops_the_route() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let endpoint = silent.local_addr().unwrap();
    let key = (endpoint, Encryption::Doq);
    memory_of(key.0.ip()).record(key, Outcome::Answered, Instant::now());

    let request = query("dropped.test");
    let route = EncryptedRoute {
        endpoint,
        encryption: Encryption::Doq,
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut asked = crate::AuthorityExchange::encrypted(route, &request, deadline).unwrap();
    let poller = onetdns_core::poll::Poller::new().unwrap();
    assert!(asked.advance(&request, &poller, 0).is_none());
    drop(asked);
    assert!(
        matches!(status(key), Some(Status::Answered(_))),
        "버린 질의가 결과를 남겼습니다"
    );

    OpportunisticEncryption::with_ports(free_addr().port(), endpoint.port()).outlasted(route);
    assert_eq!(status(key), None, "인내 시간을 넘긴 경로가 남았습니다");
}

#[test]
fn a_shortage_on_this_side_leaves_what_is_known_of_the_server() {
    let key = (SocketAddr::from(([192, 0, 2, 7], 853)), Encryption::Doq);
    memory_of(key.0.ip()).record(key, Outcome::Answered, Instant::now());
    settle(key, PROBE_TIMEOUT, Some(&ForwardError::Busy));
    assert!(
        matches!(status(key), Some(Status::Answered(_))),
        "소켓이 모자라 묻지 못한 것을 서버의 실패로 적었습니다"
    );
}

#[test]
fn a_server_that_resets_is_not_probed_again_within_damping() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = accepts.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let doq_port = free_addr().port();
    let encryption = OpportunisticEncryption::with_ports(endpoint.port(), doq_port);
    let server = endpoint.ip();
    let dot = (endpoint, Encryption::Dot);
    let doq = (SocketAddr::new(server, doq_port), Encryption::Doq);
    let failed = |key| matches!(status(key), Some(Status::Failed(_)));

    encryption.probe(server, &query("first.test"));
    assert!(wait_until(PROBED, || failed(doq) && failed(dot)));

    for _ in 0..3 {
        encryption.probe(server, &query("again.test"));
    }
    thread::sleep(Duration::from_millis(200));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert!(failed(dot) && failed(doq));
    assert_eq!(encryption.route(server), None);
}

#[test]
fn a_timeout_counts_as_failure_only_with_the_probe_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            held.push(stream);
        }
    });
    let key = (endpoint, Encryption::Dot);
    let route = EncryptedRoute {
        endpoint,
        encryption: Encryption::Dot,
    };
    let ask = |timeout| exchange(route, &query("silent.test"), timeout);

    memory_of(key.0.ip()).record(key, Outcome::Answered, Instant::now());
    assert!(matches!(
        ask(Duration::from_millis(300)),
        Err(ForwardError::Timeout)
    ));
    assert_eq!(status(key), None);

    assert!(matches!(ask(PROBE_TIMEOUT), Err(ForwardError::Timeout)));
    assert!(matches!(status(key), Some(Status::Failed(_))));
}
