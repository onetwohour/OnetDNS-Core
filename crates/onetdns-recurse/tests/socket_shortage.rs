//! Resolution with every upstream socket taken. That leaves none for anything else in the process,
//! so this binary holds only these tests and runs them one at a time.
#![cfg(unix)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Mutex, MutexGuard, Once, PoisonError};
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_core::upstream;
use onetdns_proto::{Header, Message, Name, RData, Record, RecordType};
use onetdns_recurse::reactor::{Reactor, SubmitOutcome};
use onetdns_recurse::{RecurseError, Recursor};

/// Lowers the soft descriptor limit first, since the process reads it once: upstream sockets are
/// capped at a quarter of it, so taking every place then costs a few sockets.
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
fn a_name_server_address_is_found_without_a_second_socket() {
    let _alone = alone();
    let recursor = recursor(spawn_root());
    assert_eq!(answers_over_one_socket(&recursor, "www.deleg."), 1);
}

#[test]
fn the_other_address_family_is_asked_without_a_second_socket() {
    let _alone = alone();
    let root = spawn_root();
    serve_root(onetdns_core::udp::bind((Ipv6Addr::LOCALHOST, root.port())).unwrap());
    // The root is asked over IPv4; the only server of `v6.` needs IPv6.
    assert_eq!(answers_over_one_socket(&recursor(root), "www.v6."), 1);
}

#[test]
fn an_alias_is_followed_without_a_second_socket() {
    let _alone = alone();
    let recursor = recursor(spawn_root());
    assert_eq!(answers_over_one_socket(&recursor, "alias."), 2);
}

/// Resolves `qname` while its first query holds the last socket, and counts the answer's records.
fn answers_over_one_socket(recursor: &Recursor, qname: &str) -> usize {
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str(qname).unwrap();
    let mut now = Instant::now();
    assert!(matches!(
        reactor.submit(recursor, name, RecordType::A, false, 1, now),
        SubmitOutcome::Accepted
    ));
    let _held = every_place();
    let deadline = now + Duration::from_secs(10);
    let mut ready = Vec::new();
    loop {
        reactor.advance(recursor, &ready, now);
        if let Some(completion) = reactor.done.pop() {
            return match completion.result {
                Ok(found) => found.message.answers.len(),
                Err(error) => panic!("해석이 실패했습니다: {error}"),
            };
        }
        assert!(now < deadline, "해석이 시간 안에 끝나지 않았습니다");
        let wake = reactor
            .next_wake()
            .expect("해석이 끝나지 않은 채 멈췄습니다");
        poller
            .wait(&mut ready, Some(wake.saturating_duration_since(now)))
            .unwrap();
        now = Instant::now();
    }
}
