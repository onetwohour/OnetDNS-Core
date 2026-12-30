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
use crate::testing::{answer_for, query, wait_until};
use crate::ConnectionExchange;

const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

fn status(key: Key) -> Option<Status> {
    memory_of(key.0.ip()).status.peek(&ByServer(key)).copied()
}

fn ask_within(
    endpoint: SocketAddr,
    encryption: Encryption,
    name: &str,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    let request = query(name);
    let route = EncryptedRoute {
        endpoint,
        encryption,
    };
    ConnectionExchange::encrypted(route, &request, timeout)?.run(&request)
}

fn ask(route: EncryptedRoute, name: &str) -> Result<Message, ForwardError> {
    ask_within(route.endpoint, route.encryption, name, SOON * 3)
}

fn ask_doq(endpoint: SocketAddr, name: &str) -> Result<Message, ForwardError> {
    ask_within(endpoint, Encryption::Doq, name, SOON * 3)
}

/// More than loopback needs, and more than a probe that has to give up on DoQ: a closed UDP port
/// reports nothing on Windows, so such a probe reaches DoT only once DoQ has timed out.
const SOON: Duration = Duration::from_secs(10);

/// Its certificate names no address the client knows, so a handshake that completes proves
/// nothing was checked.
fn doq_server(act: impl FnMut(&Message, &Arrival) -> Act + Send + 'static) -> QuicUpstream {
    quic_upstream(b"doq", "unrelated.test", act)
}

fn answer(query: &Message, _: &Arrival) -> Act {
    Act::Answer(answer_for(query, ANSWER))
}

/// A memory of its own and a server to remember in it, asked over DoQ first.
fn remembering(answered: bool) -> (Memory, Endpoints) {
    let endpoint = SocketAddr::from(([192, 0, 2, 1], 853));
    let hasher = RandomState::new();
    let server = Endpoints {
        keys: Encryption::ALL.map(|encryption| (endpoint, encryption)),
        hash: hasher.hash_one(endpoint.ip()),
        answered,
    };
    (Memory::with_hasher(8, &hasher), server)
}

#[test]
fn memory_keeps_answers_for_persistence_and_failures_for_damping() {
    let (mut memory, server) = remembering(true);
    let [doq, dot] = server.keys;
    let start = Instant::now();

    assert_eq!(memory.claim_probe(&server, start), Some(doq));
    assert_eq!(memory.claim_probe(&server, start), None, "이미 조사하는 중");
    memory.record(doq, Outcome::Failed, start);
    assert_eq!(memory.route(&server, start), None);
    assert_eq!(memory.claim_probe(&server, start), Some(dot));
    memory.record(dot, Outcome::Answered, start);
    assert_eq!(memory.route(&server, start), Some(dot));
    assert_eq!(
        memory.claim_probe(&server, start + DAMPING),
        None,
        "DoT로 답하는 서버를 또 조사합니다"
    );

    let later = start + PERSISTENCE;
    assert_eq!(memory.route(&server, later), None, "답한 지 오래됐습니다");
    assert_eq!(memory.claim_probe(&server, later), Some(doq));
}

#[test]
/// A zone may name anyone's address, and the first DoQ packet is many times what made it go out.
fn a_server_that_has_not_answered_is_probed_over_dot_alone() {
    let (mut memory, mut server) = remembering(false);
    let [doq, dot] = server.keys;
    let now = Instant::now();
    assert_eq!(memory.claim_probe(&server, now), Some(dot));
    memory.record(dot, Outcome::Failed, now);
    assert_eq!(memory.claim_probe(&server, now), None);
    server.answered = true;
    assert_eq!(memory.claim_probe(&server, now), Some(doq));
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
        "둘 다 답하면 질의는 DoQ로 갑니다"
    );
}

#[test]
fn a_short_timeout_drops_a_success_but_not_a_failure_or_a_probe() {
    let (mut memory, server) = remembering(true);
    let [doq, dot] = server.keys;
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

    assert_eq!(memory.claim_probe(&server, now), Some(doq));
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
    assert!(wait_until(SOON, || encryption.route(server).is_some()));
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

    let response = ask(route, "next.test").unwrap();
    assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "조사한 연결을 다음 질의에 쓰지 않았습니다"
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
    assert!(wait_until(SOON, || encryption.route(server).is_some()));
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
fn a_server_that_answers_wrongly_over_doq_is_asked_over_dot_in_the_same_probe() {
    let doq = doq_server(|_, _| Act::Answer(answer_for(&query("other.test"), ANSWER)));
    let dot = dot_upstream(ANSWER, Script::Each);
    let encryption = OpportunisticEncryption::with_ports(dot.addr.port(), doq.addr.port());
    let server = dot.addr.ip();
    encryption.probe(server, &query("probe.test"));
    assert!(wait_until(SOON, || encryption.route(server).is_some()));
    let route = encryption.route(server).unwrap();
    assert_eq!(route.encryption, Encryption::Dot);
    assert!(matches!(
        status((doq.addr, Encryption::Doq)),
        Some(Status::Failed(_))
    ));
}

#[test]
/// The third query fails on a kept connection, and the one opened in its place spends a ticket.
/// It answers from early data, so its own ticket comes only with the next answer.
fn every_doq_connection_leaves_a_ticket_of_its_own() {
    let mut answered = HashSet::new();
    let upstream = doq_server(move |query, arrival| {
        if arrival.connection > 2 || answered.insert(arrival.connection) {
            answer(query, arrival)
        } else {
            Act::Reset
        }
    });
    let endpoint = upstream.addr;
    let request = query("ticket.test");
    let route = EncryptedRoute {
        endpoint,
        encryption: Encryption::Doq,
    };
    let at_once =
        [(); 2].map(|()| ConnectionExchange::encrypted(route, &request, SOON * 3).unwrap());
    for exchange in at_once {
        exchange.run(&request).expect("첫 질의");
    }
    for _ in 0..2 {
        ask_doq(endpoint, "ticket.test").expect("새 연결로 물어야 합니다");
    }
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 3);
    let tickets = || tickets::client_config(endpoint, Encryption::Doq).session;
    assert_eq!(std::iter::from_fn(tickets).count(), 2);
}

#[test]
/// A connection leaves a ticket; once it is gone, the next query resumes and goes out as early
/// data the server accepts.
fn a_new_doq_connection_resumes_with_the_query_in_early_data() {
    let early = Arc::new(AtomicUsize::new(0));
    let counted = early.clone();
    let upstream = doq_server(move |query, arrival| {
        counted.fetch_add(usize::from(arrival.early), Ordering::Relaxed);
        if arrival.connection == 1 {
            Act::AnswerAndVanish(answer_for(query, ANSWER))
        } else {
            answer(query, arrival)
        }
    });
    ask_doq(upstream.addr, "first.test").expect("첫 질의");
    let response = ask_doq(upstream.addr, "resumed.test").expect("새 연결로 물어야 합니다");
    assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
    assert_eq!(early.load(Ordering::Relaxed), 1);
}

#[test]
/// A query sent this way because of the record finds the connection.
fn a_connection_is_kept_before_its_answer_is_recorded() {
    let upstream = doq_server(answer);
    let endpoint = upstream.addr;
    let unrecorded = memory_of(endpoint.ip());
    let first = thread::spawn(move || ask_doq(endpoint, "kept.test"));
    let second = thread::spawn(move || {
        // Whatever this finds, it answers only after the first did.
        thread::sleep(Duration::from_millis(500));
        ask_doq(endpoint, "after.test")
    });
    let connections = || upstream.connections.load(Ordering::Relaxed);
    assert!(wait_until(SOON, || connections() > 0));
    thread::sleep(Duration::from_secs(1));
    drop(unrecorded);
    first.join().unwrap().unwrap();
    second.join().unwrap().unwrap();
    assert_eq!(
        connections(),
        1,
        "답했다는 기록을 보고 온 질의가 연결을 새로 엽니다"
    );
}

#[test]
fn statuses_take_their_part() {
    let part = server_table_bytes();
    let entry = BoundedMap::<ByServer, Status>::ENTRY_BYTES;
    let shards = memory().each();
    let statuses = entry * shards.map(|shard| shard.status.cap()).sum::<usize>();
    assert!(
        statuses <= part && statuses + entry > part,
        "상태가 제 몫을 쓰지 않습니다: {statuses} / {part}"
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
        started.elapsed() < SOON,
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
    let mut asked = ConnectionExchange::encrypted(route, &request, SOON).unwrap();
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
    assert!(wait_until(SOON, || failed(doq) && failed(dot)));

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
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let key = (silent.local_addr().unwrap(), Encryption::Dot);
    let ask = |timeout| ask_within(key.0, key.1, "silent.test", timeout);

    memory_of(key.0.ip()).record(key, Outcome::Answered, Instant::now());
    assert!(matches!(
        ask(Duration::from_millis(300)),
        Err(ForwardError::Timeout)
    ));
    assert_eq!(status(key), None);

    assert!(matches!(ask(PROBE_TIMEOUT), Err(ForwardError::Timeout)));
    assert!(matches!(status(key), Some(Status::Failed(_))));
}
