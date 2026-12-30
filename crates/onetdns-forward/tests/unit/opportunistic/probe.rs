use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::time::Duration;

use onetdns_core::test_sockets::{deadline_accept, free_addr};

use super::super::{OpportunisticEncryption, State};
use crate::testing::tls::{dot_upstream, Script};
use crate::testing::{query, wait_until};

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
    let claim = |limit| Probe::claim_in(&PLACES, limit, endpoints(9), &request);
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

#[test]
fn a_silent_server_holds_up_no_other_probe() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let answering = dot_upstream(ANSWER, Script::Each);
    let probed = |dot: SocketAddr| {
        let encryption = OpportunisticEncryption::with_ports(dot.port(), free_addr().port());
        encryption.probe_unanswered(dot.ip(), &query("probe.test"));
        let server = encryption.endpoints(dot.ip(), false);
        move || state(&server, server.keys[1])
    };
    let quiet = probed(silent.local_addr().unwrap());
    let _asked = deadline_accept(&silent);
    let prompt = probed(answering.addr);
    assert!(
        wait_until(PROBE_TIMEOUT / 2, || prompt() == Some(State::Encrypted)),
        "답하지 않는 서버를 기다리느라 다른 서버를 조사하지 못했습니다"
    );
    assert_eq!(quiet(), Some(State::Probing));
    assert!(
        wait_until(PROBE_TIMEOUT * 2, || quiet() == Some(State::Failed)),
        "답하지 않는 서버를 끝없이 기다립니다"
    );
}

#[test]
fn a_probe_that_panics_is_dropped_alone() {
    static PLACES: Places = Places::new();
    let request = query("probe.test");
    let mut prober = Prober::new().unwrap();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let dot = silent.local_addr().unwrap();
    let encryption = OpportunisticEncryption::with_ports(dot.port(), free_addr().port());
    let server = encryption.endpoints(dot.ip(), false);
    let probe = Probe::claim_in(&PLACES, 2, server, &request).unwrap();
    let first = prober.slot();
    prober.go_on(first, || probe.ask());

    let probe = Probe::claim_in(&PLACES, 2, endpoints(10), &request).unwrap();
    let second = prober.slot();
    prober.go_on(second, move || {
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
        let answering = dot_upstream(ANSWER, Script::Each);
        let dot = answering.addr;
        let encryption = OpportunisticEncryption::with_ports(dot.port(), free_addr().port());
        encryption.probe_unanswered(dot.ip(), &query("probe.test"));
        assert!(wait_until(PROBE_TIMEOUT, || encryption
            .route(dot.ip())
            .is_some()));
        // Probes of the tests beside this one may still run.
        assert!(
            wait_until(Duration::from_secs(60), || QUEUE
                .lock_recover()
                .waker
                .is_none()),
            "조사할 것이 없는데 스레드가 남아 있습니다"
        );
    }
}
