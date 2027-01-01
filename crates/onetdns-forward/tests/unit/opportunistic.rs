use super::*;

use std::collections::HashSet;
use std::hash::BuildHasher;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use onetdns_core::test_sockets::free_addr;
use onetdns_proto::{Message, RData};

use crate::testing::quic::{quic_upstream, Act, Arrival, QuicUpstream};
use crate::testing::{answer_for, query};
use crate::ConnectionExchange;

const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

impl OpportunisticEncryption {
    pub(crate) fn to_new_server(dot_port: u16, doq_port: u16) -> Self {
        let encryption = Self::with_ports(dot_port, doq_port);
        let server = Ipv4Addr::LOCALHOST.into();
        for key in encryption.endpoints(server, true).keys {
            memory_of(server).status.pop(&ByServer(key));
        }
        encryption
    }
}

fn status(key: Key) -> Option<Status> {
    memory_of(key.0.ip()).status.peek(&ByServer(key)).copied()
}

const PATIENCE: Duration = Duration::from_secs(30);

fn asked_over_doq(endpoint: SocketAddr, now: Instant) -> ConnectionExchange {
    let route = EncryptedRoute {
        endpoint,
        encryption: Encryption::Doq,
    };
    ConnectionExchange::encrypted(route, &query("asked.test"), PATIENCE, now).unwrap()
}

fn answered_over_doq(endpoint: SocketAddr, now: Instant) -> Ipv4Addr {
    address(asked_over_doq(endpoint, now), now)
}

fn address(asked: ConnectionExchange, now: Instant) -> Ipv4Addr {
    let answer = asked.run_at(&query("asked.test"), now).unwrap();
    match answer.answers[0].rdata {
        RData::A(address) => address,
        ref other => panic!("{other:?}"),
    }
}

fn doq_server(act: impl FnMut(&Message, &Arrival) -> Act + Send + 'static) -> QuicUpstream {
    quic_upstream(b"doq", "unrelated.test", act)
}

fn answer(query: &Message, _: &Arrival) -> Act {
    Act::Answer(answer_for(query, ANSWER))
}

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
fn a_server_that_failed_is_probed_again_once_damping_ends() {
    let (mut memory, server) = remembering(true);
    let start = Instant::now();
    for key in server.keys {
        memory.record(key, Outcome::Failed, start);
    }
    let again = start + DAMPING;
    assert_eq!(
        memory.claim_probe(&server, again - Duration::from_millis(1)),
        None
    );
    assert_eq!(memory.claim_probe(&server, again), Some(server.keys[0]));
}

#[test]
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
    let now = Instant::now();
    let at_once = [(); 2].map(|()| asked_over_doq(endpoint, now));
    for asked in at_once {
        address(asked, now);
    }
    for _ in 0..2 {
        answered_over_doq(endpoint, now);
    }
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 3);
    let tickets = || tickets::client_config(endpoint, Encryption::Doq).session;
    assert_eq!(std::iter::from_fn(tickets).count(), 2);
}

#[test]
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
    let now = Instant::now();
    answered_over_doq(upstream.addr, now);
    let resumed = asked_over_doq(upstream.addr, now);
    let late = resumed.gives_up_at();
    assert_eq!(address(resumed, late), ANSWER);
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
    assert_eq!(early.load(Ordering::Relaxed), 1);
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
    let now = Instant::now();
    for _ in 0..2 {
        assert_eq!(answered_over_doq(endpoint, now), ANSWER);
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
    let now = Instant::now();
    answered_over_doq(endpoint, now);
    let unheard = asked_over_doq(endpoint, now);
    let late = unheard.gives_up_at();
    assert!(
        late < now + PATIENCE,
        "이어 둔 연결에 질의의 시간을 모두 줬습니다"
    );
    assert_eq!(address(unheard, late), ANSWER);
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
}

#[test]
fn a_dropped_doq_query_records_nothing_and_an_outlasted_one_drops_the_route() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let endpoint = silent.local_addr().unwrap();
    let key = (endpoint, Encryption::Doq);
    let now = Instant::now();
    memory_of(key.0.ip()).record(key, Outcome::Answered, now);

    let mut asked = asked_over_doq(endpoint, now);
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let ended = asked.advance(&query("asked.test"), &poller, 0, now);
    assert!(ended.is_none());
    drop(asked);
    assert!(
        matches!(status(key), Some(Status::Answered(_))),
        "버린 질의가 결과를 남겼습니다"
    );

    let route = EncryptedRoute {
        endpoint,
        encryption: Encryption::Doq,
    };
    OpportunisticEncryption::with_ports(free_addr().port(), endpoint.port()).outlasted(route, now);
    assert_eq!(status(key), None, "인내 시간을 넘긴 경로가 남았습니다");
}

#[test]
fn a_server_no_connection_can_start_to_counts_as_failed() {
    // Unix refuses a multicast address at once, and Windows port 0.
    let endpoint = SocketAddr::from(([224, 0, 0, 1], 0));
    let encryption = Encryption::Dot;
    let route = EncryptedRoute {
        endpoint,
        encryption,
    };
    let now = Instant::now();
    let started = ConnectionExchange::encrypted(route, &query("asked.test"), PATIENCE, now);
    assert!(matches!(started, Err(ForwardError::Io(_))));
    assert_eq!(status((endpoint, encryption)), Some(Status::Failed(now)));
}

#[test]
fn a_shortage_on_this_side_leaves_what_is_known_of_the_server() {
    let key = (SocketAddr::from(([192, 0, 2, 7], 853)), Encryption::Doq);
    let now = Instant::now();
    memory_of(key.0.ip()).record(key, Outcome::Answered, now);
    settle(key, PROBE_TIMEOUT, Some(&ForwardError::Busy), now);
    assert!(
        matches!(status(key), Some(Status::Answered(_))),
        "소켓이 모자라 묻지 못한 것을 서버의 실패로 적었습니다"
    );
}

#[test]
fn a_timeout_counts_as_failure_only_with_the_probe_timeout() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let key = (silent.local_addr().unwrap(), Encryption::Dot);
    let route = EncryptedRoute {
        endpoint: key.0,
        encryption: key.1,
    };
    let (request, now) = (query("silent.test"), Instant::now());
    let time_out = |timeout| {
        let asked = ConnectionExchange::encrypted(route, &request, timeout, now).unwrap();
        let result = asked.run_at(&request, now + timeout);
        assert_eq!(result.err(), Some(ForwardError::Timeout));
    };

    memory_of(key.0.ip()).record(key, Outcome::Answered, now);
    time_out(PROBE_TIMEOUT - Duration::from_millis(1));
    assert_eq!(status(key), None);

    time_out(PROBE_TIMEOUT);
    assert!(matches!(status(key), Some(Status::Failed(_))));
}
