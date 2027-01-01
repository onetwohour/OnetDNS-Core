use super::*;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::Duration;

use onetdns_core::test_sockets::free_addr;
use onetdns_core::test_time::{wait_until, WAIT};
use onetdns_proto::RData;

use crate::opportunistic::{Encryption, State};
use crate::testing::quic::{quic_upstream, Act};
use crate::testing::tls::{dot_upstream, Script};
use crate::testing::{answer_for, query};

const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

fn state(server: &Endpoints, key: Key) -> Option<State> {
    let mut memory = memory().lock_hashed(server.hash);
    memory.state(server, key, Instant::now())
}

fn endpoints(last: u8) -> Endpoints {
    let server = IpAddr::from([198, 51, 100, last]);
    OpportunisticEncryption::default().endpoints(server, true)
}

#[test]
fn a_probe_without_a_place_leaves_the_server_free_to_probe() {
    static PLACES: Places = Places::new();
    let request = query("probe.test");
    let claim = |limit| Probe::claim_in(&PLACES, limit, endpoints(9), || request.clone());
    let server = endpoints(9);
    let doq = server.keys[0];

    assert!(claim(0).is_none());
    assert_eq!(
        state(&server, doq),
        None,
        "자리가 없어 묻지 않은 서버를 조사 중으로 남기면 다시는 조사하지 않습니다"
    );

    let probe = claim(1).expect("자리가 있습니다");
    assert_eq!(state(&server, doq), Some(State::Probing));
    assert!(claim(2).is_none(), "한 서버를 둘이 조사합니다");
    drop(probe);
    assert_eq!(state(&server, doq), None);
    assert_eq!(PLACES.left(1), 1);
}

fn prober() -> Prober {
    Prober::new(Arc::new(Waker::new().unwrap())).unwrap()
}

fn waited(prober: &Prober, wait: Duration) -> Vec<Ready> {
    let mut ready = Vec::new();
    prober.poller.wait(&mut ready, Some(wait)).unwrap();
    ready
}

struct TestProber {
    prober: Prober,
    now: Instant,
}

impl TestProber {
    fn new() -> Self {
        Self {
            prober: prober(),
            now: Instant::now(),
        }
    }

    fn probe(&mut self, server: Endpoints) {
        let probe = Probe::claim(server, || query("probe.test")).expect("조사할 서버입니다");
        let (slot, now) = (self.prober.slot(), self.now);
        self.prober.go_on(slot, now, || probe.ask(now));
    }

    fn turn(&mut self, wait: Duration) {
        let ready = waited(&self.prober, wait);
        self.prober.turn(&ready, self.now);
    }

    fn wait_for(&mut self, failure: &str, met: impl Fn(&Prober) -> bool) {
        wait_until(failure, || {
            self.turn(Duration::from_millis(1));
            met(&self.prober)
        });
    }

    fn finish(&mut self) {
        self.wait_for("조사가 끝나지 않습니다", Prober::is_idle);
    }

    fn pass(&mut self, time: Duration) {
        let until = self.now + time;
        while let Some(due) = self.prober.timers.next_due().filter(|&due| due <= until) {
            self.now = self.now.max(due);
            self.turn(Duration::ZERO);
            let next = self.prober.timers.next_due();
            assert!(
                next.is_none_or(|next| next > self.now),
                "지난 시한이 남았습니다"
            );
        }
        self.now = until;
    }
}

fn silent_udp() -> (UdpSocket, u16) {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

fn answer(route: EncryptedRoute, now: Instant) -> RData {
    let request = query("next.test");
    let asked = ConnectionExchange::encrypted(route, &request, PROBE_TIMEOUT, now).unwrap();
    let answer = asked.run_at(&request, now).unwrap();
    answer.answers[0].rdata.clone()
}

#[test]
fn a_server_offering_only_dot_is_asked_over_it_after_one_probe() {
    let upstream = dot_upstream(ANSWER, Script::Each);
    let (_held, doq_port) = silent_udp();
    let endpoint = upstream.addr;
    let encryption = OpportunisticEncryption::to_new_server(endpoint.port(), doq_port);
    let mut prober = TestProber::new();
    assert_eq!(encryption.route(endpoint.ip(), prober.now), None);

    prober.probe(encryption.endpoints(endpoint.ip(), true));
    prober.pass(PROBE_TIMEOUT);
    prober.finish();
    let route = encryption.route(endpoint.ip(), prober.now).unwrap();
    assert_eq!(route.endpoint, endpoint);
    assert_eq!(route.encryption, Encryption::Dot);
    let server = encryption.endpoints(endpoint.ip(), true);
    assert_eq!(state(&server, server.keys[0]), Some(State::Failed));

    assert_eq!(answer(route, prober.now), RData::A(ANSWER));
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "조사한 연결을 다음 질의에 쓰지 않았습니다"
    );
}

#[test]
fn a_server_offering_doq_is_asked_over_it_before_dot_is_tried() {
    let upstream = quic_upstream(b"doq", "unrelated.test", |query, _| {
        Act::Answer(answer_for(query, ANSWER))
    });
    let endpoint = upstream.addr;
    let encryption = OpportunisticEncryption::to_new_server(free_addr().port(), endpoint.port());
    let mut prober = TestProber::new();
    prober.probe(encryption.endpoints(endpoint.ip(), true));
    prober.finish();
    let route = encryption.route(endpoint.ip(), prober.now).unwrap();
    assert_eq!(route.encryption, Encryption::Doq);
    let server = encryption.endpoints(endpoint.ip(), true);
    assert_eq!(state(&server, server.keys[1]), None);

    assert_eq!(answer(route, prober.now), RData::A(ANSWER));
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 1);
}

#[test]
fn a_server_that_answers_wrongly_over_doq_is_asked_over_dot_in_the_same_probe() {
    let doq = quic_upstream(b"doq", "unrelated.test", |_, _| {
        Act::Answer(answer_for(&query("other.test"), ANSWER))
    });
    let dot = dot_upstream(ANSWER, Script::Each);
    let encryption = OpportunisticEncryption::to_new_server(dot.addr.port(), doq.addr.port());
    let mut prober = TestProber::new();
    prober.probe(encryption.endpoints(dot.addr.ip(), true));
    prober.finish();
    let route = encryption.route(dot.addr.ip(), prober.now).unwrap();
    assert_eq!(route.encryption, Encryption::Dot);
    let server = encryption.endpoints(dot.addr.ip(), true);
    assert_eq!(state(&server, server.keys[0]), Some(State::Failed));
}

#[test]
fn a_server_that_resets_is_not_probed_again_within_damping() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    std::thread::spawn(move || listener.incoming().for_each(drop));
    let (_held, doq_port) = silent_udp();
    let encryption = OpportunisticEncryption::to_new_server(endpoint.port(), doq_port);
    let server = || encryption.endpoints(endpoint.ip(), true);
    let mut prober = TestProber::new();
    prober.probe(server());
    prober.pass(PROBE_TIMEOUT);
    prober.finish();
    for key in server().keys {
        assert_eq!(state(&server(), key), Some(State::Failed), "{key:?}");
    }
    assert!(Probe::claim(server(), || query("again.test")).is_none());
    assert_eq!(encryption.route(endpoint.ip(), prober.now), None);
}

#[test]
fn silent_servers_hold_up_no_other_probe() {
    let silent = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let answering = dot_upstream(ANSWER, Script::Each);
    let mut prober = TestProber::new();
    let mut probed = |dot: SocketAddr| {
        let encryption = OpportunisticEncryption::to_new_server(dot.port(), free_addr().port());
        prober.probe(encryption.endpoints(dot.ip(), false));
        let server = encryption.endpoints(dot.ip(), false);
        move || state(&server, server.keys[1])
    };
    let quiet = silent
        .each_ref()
        .map(|dot| probed(dot.local_addr().unwrap()));
    let prompt = probed(answering.addr);
    prober.wait_for(
        "답하지 않는 서버를 기다리느라 다른 서버를 조사하지 못했습니다",
        |_| prompt() == Some(State::Encrypted),
    );
    for state in &quiet {
        assert_eq!(state(), Some(State::Probing));
    }
    prober.pass(PROBE_TIMEOUT);
    for state in quiet {
        assert_eq!(
            state(),
            Some(State::Failed),
            "답하지 않는 서버를 끝없이 기다립니다"
        );
    }
    assert!(prober.prober.is_idle());
}

#[test]
fn a_call_for_a_new_probe_ends_only_one_wait() {
    let mut prober = prober();
    prober.waker.wake();
    let woken = waited(&prober, WAIT);
    assert_eq!(woken.len(), 1);
    prober.turn(&woken, Instant::now());
    assert_eq!(waited(&prober, Duration::ZERO), []);
}

#[test]
fn a_probe_that_panics_is_dropped_alone() {
    static PLACES: Places = Places::new();
    let request = query("probe.test");
    let mut prober = prober();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let dot = silent.local_addr().unwrap();
    let encryption = OpportunisticEncryption::to_new_server(dot.port(), free_addr().port());
    let server = encryption.endpoints(dot.ip(), false);
    let probe = Probe::claim_in(&PLACES, 2, server, || request.clone()).unwrap();
    let first = prober.slot();
    let now = Instant::now();
    prober.go_on(first, now, || probe.ask(now));

    let probe = Probe::claim_in(&PLACES, 2, endpoints(10), || request.clone()).unwrap();
    let second = prober.slot();
    prober.go_on(second, now, move || {
        let _probe = probe;
        panic!("조사 하나가 패닉했습니다")
    });
    let server = endpoints(10);
    assert_eq!(state(&server, server.keys[0]), None);
    assert_eq!(PLACES.left(2), 1);
    assert!(!prober.is_idle() && prober.asking[first].is_some());
    assert_eq!(prober.slot(), second);
}

#[test]
fn the_thread_ends_with_its_last_probe_and_starts_again_for_the_next() {
    for _ in 0..2 {
        wait_until("조사가 답을 받지 못합니다", || {
            let answering = dot_upstream(ANSWER, Script::Each);
            let dot = answering.addr;
            let encryption = OpportunisticEncryption::to_new_server(dot.port(), free_addr().port());
            encryption.probe_unanswered(dot.ip(), || query("probe.test"));
            let server = encryption.endpoints(dot.ip(), false);
            let found = || state(&server, server.keys[1]);
            wait_until("조사가 끝나지 않습니다", || {
                found() != Some(State::Probing)
            });
            found() == Some(State::Encrypted)
        });
        wait_until(
            "조사할 것이 없는데 스레드가 남아 있습니다",
            || QUEUE.lock_recover().waker.is_none(),
        );
    }
}
