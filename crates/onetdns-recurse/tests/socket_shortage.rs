//! Resolution with every upstream socket taken. That leaves none for anything else in the process,
//! so this binary holds only these tests and runs them one at a time.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_core::test_sockets::{every_upstream_place, lower_descriptor_limit};
use onetdns_proto::{Header, Message, Name, RData, Record, RecordType};
use onetdns_recurse::reactor::{Reactor, SubmitOutcome};
use onetdns_recurse::{RecurseError, Recursor};

fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    lower_descriptor_limit();
    alone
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
            if let Some(response) = answer(&buf[..n], true) {
                let _ = sock.send_to(&response, from);
            }
        }
    });
}

/// The root's answer to `query`. It delegates `deleg.` to `ns.other.` without glue and `v6.` to
/// `ns.v6.` at `::1` alone, points `alias.` at `target.`, cuts `cut.` short over UDP, and answers
/// any other name itself, with its own address for `ns.other.`.
fn answer(query: &[u8], over_udp: bool) -> Option<Vec<u8>> {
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
    } else if asked == "cut" && over_udp {
        response.header.truncated = true;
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

    let held = every_upstream_place();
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

#[test]
fn a_reply_cut_short_is_asked_for_over_tcp_without_a_second_socket() {
    let _alone = alone();
    let root = spawn_root();
    let listener = TcpListener::bind(root).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len = [0; 2];
        stream.read_exact(&mut len).unwrap();
        let mut query = vec![0; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut query).unwrap();
        let response = answer(&query, false).unwrap();
        let len = u16::try_from(response.len()).unwrap().to_be_bytes();
        stream.write_all(&[&len[..], &response].concat()).unwrap();
    });
    assert_eq!(answers_over_one_socket(&recursor(root), "cut."), 1);
}

/// Resolves `qname` while its first query holds the last socket, and counts the answer's records.
fn answers_over_one_socket(recursor: &Recursor, qname: &str) -> usize {
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    submit(&mut reactor, recursor, qname);
    let _held = every_upstream_place();
    drive(&mut reactor, recursor, &poller, 1);
    match reactor.done.remove(0).result {
        Ok(found) => found.message.answers.len(),
        Err(error) => panic!("해석이 실패했습니다: {error}"),
    }
}

/// Elsewhere a socket cannot change its port, and closes with its walk.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn the_sockets_of_a_burst_go_with_it() {
    const BURST: usize = 24;
    let _alone = alone();
    let root = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    root.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let recursor = recursor(root.local_addr().unwrap());
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    for at in 0..BURST {
        submit(&mut reactor, &recursor, &format!("q{at}."));
    }
    let mut buf = [0; 1500];
    let asked = [(); BURST].map(|()| {
        let (n, from) = root.recv_from(&mut buf).unwrap();
        (answer(&buf[..n], true).unwrap(), from)
    });
    for (response, from) in asked {
        root.send_to(&response, from).unwrap();
    }
    drive(&mut reactor, &recursor, &poller, BURST);
    assert!(
        every_upstream_place().len() > onetdns_core::upstream::limit() / 2,
        "몰린 해석이 끝난 뒤에도 소켓이 자리를 쥐고 있습니다"
    );
}

fn submit(reactor: &mut Reactor, recursor: &Recursor, qname: &str) {
    let name = Name::from_str(qname).unwrap();
    let submitted = reactor.submit(recursor, name, RecordType::A, false, 1, Instant::now());
    assert!(matches!(submitted, SubmitOutcome::Accepted));
}

/// Until `count` resolutions have ended.
fn drive(reactor: &mut Reactor, recursor: &Recursor, poller: &Poller, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = Vec::new();
    loop {
        let now = Instant::now();
        reactor.advance(recursor, &ready, now);
        if reactor.done.len() == count {
            return;
        }
        assert!(now < deadline, "해석이 시간 안에 끝나지 않았습니다");
        let wake = reactor
            .next_wake()
            .expect("해석이 끝나지 않은 채 멈췄습니다");
        let left = wake.saturating_duration_since(now);
        poller.wait(&mut ready, Some(left)).unwrap();
    }
}
