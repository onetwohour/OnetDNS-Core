//! Resolution with every upstream socket, or every extra worker place, taken. Taking them all
//! leaves none for anything else in the process, so this binary holds only these tests and runs
//! them one at a time.
#![cfg(unix)]

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_core::upstream;
use onetdns_core::workers::{self, Extra};
use onetdns_proto::{Header, Message, Name, RData, Record, RecordType};
use onetdns_recurse::reactor::{Completion, Reactor, SubmitOutcome};
use onetdns_recurse::{RecurseError, Recursor};

/// Lowers the soft descriptor limit first, since the process reads it once: upstream sockets, and
/// with them extra worker places, are capped at a quarter of it, so taking every place then costs
/// a few sockets or threads.
fn alone() -> MutexGuard<'static, ()> {
    static LOWER: Once = Once::new();
    static ALONE: Mutex<()> = Mutex::new(());
    LOWER.call_once(|| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit and setrlimit only read and write the struct passed.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = limit.rlim_cur.min(64);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
        }
    });
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Upstream sockets opened until the limit refuses one.
fn every_place() -> Vec<upstream::Socket<UdpSocket>> {
    let mut held = Vec::new();
    loop {
        match upstream::udp((Ipv4Addr::UNSPECIFIED, 0).into()) {
            Ok(sock) => held.push(sock),
            Err(error) => {
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::QuotaExceeded,
                    "소켓 한도가 아닌 이유로 소켓을 열지 못했습니다: {error}"
                );
                return held;
            }
        }
    }
}

/// The root, answering each query as it comes.
fn spawn_root() -> SocketAddr {
    let sock = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    serve_root(sock);
    addr
}

fn serve_root(sock: UdpSocket) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Some(response) = answer(&buf[..n]) {
                let _ = sock.send_to(&response, from);
            }
        }
    });
}

/// A root that holds every query until an empty datagram reaches it, then answers the held ones and
/// every later one. The names it is asked collect in the set returned.
fn spawn_holding_root() -> (SocketAddr, Arc<Mutex<HashSet<String>>>) {
    let sock = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(HashSet::new()));
    let names = Arc::clone(&asked);
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let mut held = Vec::new();
        let mut released = false;
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            released |= n == 0;
            if let Ok(request) = Message::parse(&buf[..n]) {
                let lowered = request.questions.iter().map(|q| q.name.to_ascii_lower());
                names.lock().unwrap().extend(lowered);
                held.push((buf[..n].to_vec(), from));
            }
            if !released {
                continue;
            }
            for (query, from) in held.drain(..) {
                if let Some(response) = answer(&query) {
                    let _ = sock.send_to(&response, from);
                }
            }
        }
    });
    (addr, asked)
}

/// The root's answer to `query`. It delegates `deleg.` to `ns.other.` without glue and `v6.` to
/// `ns.v6.` at `::1` alone, points `alias.` at `target.`, and answers any other name itself, with
/// its own address for `ns.other.`.
fn answer(query: &[u8]) -> Option<Vec<u8>> {
    let request = Message::parse(query).ok()?;
    let question = request.questions.first().cloned()?;
    let mut response = Message {
        header: Header {
            id: request.header.id,
            response: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let asked = question.name.to_ascii_lower();
    if asked == "deleg" {
        response.authorities.push(Record::new(
            Name::from_str("deleg.").unwrap(),
            3600,
            RData::Ns(Name::from_str("ns.other.").unwrap()),
        ));
    } else if asked == "v6" {
        response.authorities.push(Record::new(
            Name::from_str("v6.").unwrap(),
            3600,
            RData::Ns(Name::from_str("ns.v6.").unwrap()),
        ));
        response.additionals.push(Record::new(
            Name::from_str("ns.v6.").unwrap(),
            3600,
            RData::Aaaa(Ipv6Addr::LOCALHOST),
        ));
    } else if asked == "alias" {
        response.header.authoritative = true;
        response.answers.push(Record::new(
            question.name.clone(),
            60,
            RData::Cname(Name::from_str("target.").unwrap()),
        ));
    } else {
        response.header.authoritative = true;
        if question.qtype == RecordType::A {
            let address = match asked.as_str() {
                "ns.other" => Ipv4Addr::LOCALHOST,
                _ => Ipv4Addr::new(192, 0, 2, 7),
            };
            response
                .answers
                .push(Record::new(question.name.clone(), 60, RData::A(address)));
        }
    }
    response.questions.push(question);
    Some(response.try_encode().unwrap())
}

fn recursor(root: SocketAddr) -> Recursor {
    Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(root.port())
        .with_server_acl(
            vec![],
            vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()],
        )
}

#[test]
fn without_a_free_socket_a_resolution_fails_at_once_and_blames_no_server() {
    let _alone = alone();
    let recursor = recursor(spawn_root());
    let name = Name::from_str("busy.").unwrap();

    let held = every_place();
    // Three failures in a row would take the root out of rotation.
    for _ in 0..3 {
        let started = Instant::now();
        assert_eq!(
            recursor.resolve(&name, RecordType::A).err(),
            Some(RecurseError::Busy),
            "소켓이 없어 묻지 못한 해석을 다른 실패로 알렸습니다"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "소켓이 없는데 시간 제한까지 기다렸습니다"
        );
    }
    drop(held);

    let answer = recursor
        .resolve(&name, RecordType::A)
        .expect("묻지 못한 서버를 실패한 서버로 기록했습니다");
    assert_eq!(answer.answers.len(), 1);
}

#[test]
fn a_lane_without_a_socket_to_start_with_fails_as_busy() {
    let _alone = alone();
    let recursor = recursor(spawn_root());
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let _held = every_place();
    let now = Instant::now();
    assert!(
        matches!(
            reactor.submit(
                &recursor,
                Name::from_str("busy.").unwrap(),
                RecordType::A,
                1,
                now,
                false
            ),
            SubmitOutcome::Accepted
        ),
        "소켓이 없어 시작하지 못한 해석을 동기 경로로 넘겼습니다"
    );
    let mut out = Vec::new();
    reactor.advance(&recursor, &[], now, &mut out);
    assert!(
        matches!(out.as_slice(), [Completion::Fail(1, RecurseError::Busy)]),
        "소켓이 없어 시작하지 못한 해석을 Busy 로 끝내지 않았습니다"
    );
}

#[test]
fn a_lane_finds_a_name_server_address_without_a_second_socket() {
    let _alone = alone();
    let recursor = recursor(spawn_root());
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str("www.deleg.").unwrap();
    assert!(matches!(
        reactor.submit(&recursor, name, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    // The resolution holds the last socket; `ns.other.` is asked for with it.
    let _held = every_place();
    assert_eq!(answers(&poller, &mut reactor, &recursor), 1);
}

#[test]
fn a_lane_asks_the_other_address_family_without_a_second_socket() {
    let _alone = alone();
    let root = spawn_root();
    serve_root(onetdns_core::udp::bind((Ipv6Addr::LOCALHOST, root.port())).unwrap());
    let recursor = recursor(root);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str("www.v6.").unwrap();
    assert!(matches!(
        reactor.submit(&recursor, name, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    // The resolution holds the last socket, an IPv4 one; the only server of `v6.` needs IPv6.
    let _held = every_place();
    assert_eq!(answers(&poller, &mut reactor, &recursor), 1);
}

#[test]
fn a_lane_follows_an_alias_without_a_second_socket() {
    let _alone = alone();
    let recursor = recursor(spawn_root());
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str("alias.").unwrap();
    assert!(matches!(
        reactor.submit(&recursor, name, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    // The resolution holds the last socket; `target.` is asked with it.
    let _held = every_place();
    assert_eq!(answers(&poller, &mut reactor, &recursor), 2);
}

#[test]
/// The root holds every query, so each run keeps its place until the root is released.
fn background_runs_start_while_worker_places_are_free() {
    let _alone = alone();
    let (root, asked) = spawn_holding_root();
    // Long enough that no run gives up before the root answers.
    let recursor = Arc::new(
        Recursor::new(vec![root], Duration::from_secs(60))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    // A run holds a socket, and there are no more places than sockets: the place kept back leaves
    // a socket for a run that would start without a place.
    let _kept = Extra::try_new().expect("늘려 띄울 워커의 자리가 없습니다");
    let free = workers::limit() - 1;
    let name = |index: usize| format!("held-{index}");
    for index in 0..=free {
        let qname = Name::from_str(&name(index)).unwrap();
        recursor.complete_in_background(qname, RecordType::A, false);
    }
    assert!(
        Extra::try_new().is_none(),
        "뒤에서 마저 푸는 해석이 빈 워커 자리를 모두 쓰지 않았습니다"
    );
    wait_until(
        "뒤에서 마저 푸는 해석이 루트에 묻지 않았습니다",
        || asked.lock().unwrap().len() >= free,
    );

    onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .send_to(&[], root)
        .unwrap();
    // Each run holds its socket until its thread ends, and the next test needs them all.
    wait_until(
        "뒤에서 마저 푼 해석이 끝나지 않았습니다",
        || every_place().len() == upstream::limit(),
    );
    assert!(
        !asked.lock().unwrap().contains(&name(free)),
        "빈 워커 자리가 없을 때 넘긴 해석을 돌렸습니다"
    );
}

/// Polls `done` until it holds; past half a minute the test fails rather than hangs.
fn wait_until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs the reactor until its query is answered, and counts the answer's records.
fn answers(poller: &Poller, reactor: &mut Reactor, recursor: &Recursor) -> usize {
    let deadline = Instant::now() + Duration::from_secs(10);
    let (mut ready, mut out) = (Vec::new(), Vec::new());
    loop {
        let now = Instant::now();
        reactor.advance(recursor, &ready, now, &mut out);
        match out.pop() {
            Some(Completion::Answer(_, message)) => return message.answers.len(),
            Some(Completion::Fail(_, error)) => panic!("해석이 실패했습니다: {error}"),
            Some(Completion::Retry(_)) => panic!("해석을 동기 경로로 넘겼습니다"),
            None => assert!(now < deadline, "해석이 시간 안에 끝나지 않았습니다"),
        }
        let wake = reactor
            .next_wake()
            .expect("해석이 끝나지 않은 채 멈췄습니다");
        poller
            .wait(&mut ready, Some(wake.saturating_duration_since(now)))
            .unwrap();
    }
}
