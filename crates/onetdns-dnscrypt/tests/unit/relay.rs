use super::*;
use crate::client::{Certificate, Session};
use crate::Provider;
use onetdns_core::upstream::Pool;
use std::net::UdpSocket;
use std::sync::{OnceLock, Weak};

fn certificate_query(name: &str) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 16, 0, 1]);
    query
}

fn sealed_query(provider: &Provider) -> (Session, Vec<u8>, [u8; 12]) {
    let cert = Certificate::verify(
        &provider.cert_bytes(),
        &provider.provider_public_key(),
        crate::unix_now(),
    )
    .unwrap();
    let session = Session::new(&cert).unwrap();
    let query =
        b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";
    let (packet, nonce) = session.seal(query, 256);
    (session, packet, nonce)
}

fn open_relay() -> Relay {
    Relay::new(|_target| true).unwrap()
}

/// What comes back through `relay` for `packet`; None once the relay has given up.
fn exchange(relay: &Relay, target: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let forward = relay.accept(&wrap(target, packet)).unwrap();
    relay.send(forward, move |answer| drop(tx.send(answer.to_vec())));
    rx.recv_timeout(2 * RELAY_TIMEOUT).ok()
}

#[test]
/// What goes out must be DNSCrypt: a sealed query of plausible size or a certificate lookup.
fn only_dnscrypt_packets_are_accepted() {
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let (_, sealed, _) = sealed_query(&provider);
    let relay = open_relay();

    assert!(relay.accept(&wrap(target, &sealed)).is_some());
    let lookup = certificate_query("2.dnscrypt-cert.test");
    assert!(relay.accept(&wrap(target, &lookup)).is_some());
    let adguard = certificate_query("2.dnscrypt.default.ns1.adguard.com");
    assert!(relay.accept(&wrap(target, &adguard)).is_some());

    let mut ordinary = certificate_query("www.example.com");
    assert!(
        relay.accept(&wrap(target, &ordinary)).is_none(),
        "일반 질의"
    );
    ordinary = certificate_query("2.dnscrypt-cert.test");
    let qtype = ordinary.len() - 3;
    ordinary[qtype] = 1;
    assert!(relay.accept(&wrap(target, &ordinary)).is_none(), "TXT 아님");
    let mut answer = lookup.clone();
    answer[2] |= 0x80;
    assert!(relay.accept(&wrap(target, &answer)).is_none(), "응답");
    assert!(
        relay
            .accept(&wrap(target, &sealed[..MIN_QUERY - 1]))
            .is_none(),
        "짧음"
    );
    assert!(relay.accept(&wrap(target, &vec![7; 4097])).is_none(), "김");
    let nested = wrap(target, &sealed);
    assert!(relay.accept(&wrap(target, &nested)).is_none(), "중첩");
    let mut quic = sealed.clone();
    quic[..8].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    assert!(relay.accept(&wrap(target, &quic)).is_none(), "QUIC");
    assert!(relay.accept(&sealed).is_none(), "익명화 아님");
    assert!(
        relay.accept(&wrap(target, &sealed)[..27]).is_none(),
        "잘린 헤더"
    );
}

#[test]
/// The target policy sees the address as IPv4 when the client wrote it IPv4-mapped.
fn the_target_policy_decides_and_sees_mapped_addresses_as_ipv4() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let (_, sealed, _) = sealed_query(&provider);
    let relay = Relay::new(|target| target == "192.0.2.1:443".parse().unwrap()).unwrap();
    assert!(relay
        .accept(&wrap("192.0.2.1:443".parse().unwrap(), &sealed))
        .is_some());
    assert!(relay
        .accept(&wrap("192.0.2.1:444".parse().unwrap(), &sealed))
        .is_none());
    assert!(relay
        .accept(&wrap("[2001:db8::1]:443".parse().unwrap(), &sealed))
        .is_none());
}

/// A UDP server on loopback that answers each datagram with what `answer` makes of it.
fn fake_server(answer: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> (SocketAddr, UdpSocket) {
    let server = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = server.local_addr().unwrap();
    let worker = server.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((len, from)) = worker.recv_from(&mut buf) {
            for reply in answer(&buf[..len]) {
                let _ = worker.send_to(&reply, from);
            }
        }
    });
    (addr, server)
}

#[test]
/// A sealed answer no larger than the query comes back; one without resolver magic, one too
/// short to be sealed or one larger than the query does not.
fn only_a_sealed_answer_no_larger_than_the_query_comes_back() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let (session, sealed, nonce) = sealed_query(&provider);
    let server_provider = provider.clone();
    let (addr, _server) = fake_server(move |packet| {
        let real = crate::testing::respond(&server_provider, packet, |query| {
            let mut answer = query.to_vec();
            answer[2] |= 0x80;
            Some(answer)
        })
        .unwrap();
        let mut unsealed = real.clone();
        unsealed[0] ^= 1;
        let short = real[..MIN_RESPONSE - 1].to_vec();
        let mut big = real.clone();
        big.resize(packet.len() + 1, 0);
        vec![unsealed, short, big, real]
    });
    let answer = exchange(&open_relay(), addr, &sealed).expect("서버 응답");
    assert!(answer.len() <= sealed.len());
    let plain = session
        .open(&answer, &nonce)
        .expect("릴레이가 다른 응답을 넘겼습니다");
    assert_eq!(&plain[..2], &[0x00, 0x07]);
}

#[test]
/// What precedes the client nonce depends on the encryption system: an X25519 key, an X-Wing
/// ciphertext or a resumption ticket. The answer comes back for each.
fn answers_come_back_whatever_precedes_the_nonce() {
    // Each query here ends with its nonce, a MAC and 64 bytes of sealed query.
    const SEALED: usize = 16 + 64;
    let nonce_len = crate::CLIENT_NONCE_LEN;
    let (addr, _server) = fake_server(move |packet| {
        let nonce_at = packet.len() - SEALED - nonce_len;
        let mut answer = RESOLVER_MAGIC.to_vec();
        answer.extend_from_slice(&packet[nonce_at..nonce_at + nonce_len]);
        answer.resize(MIN_RESPONSE + 32, 7);
        vec![answer]
    });
    let ticket = [0x3c; 130];
    let resumed = [
        &b"PQResume"[..],
        &(ticket.len() as u16).to_be_bytes(),
        &ticket,
    ]
    .concat();
    for prefix in [
        [&b"x25519cm"[..], &[0x11; 32]].concat(),
        [&b"xwingcm!"[..], &[0x5a; 1120]].concat(),
        resumed,
    ] {
        let mut query = prefix;
        query.extend_from_slice(&[0x42; crate::CLIENT_NONCE_LEN]);
        query.resize(query.len() + SEALED, 0x99);
        let answer = exchange(&open_relay(), addr, &query);
        assert!(answer.is_some(), "{}바이트 질의", query.len());
    }
}

#[test]
fn a_certificate_answer_must_echo_the_lookup() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let mut lookup = certificate_query("2.dnscrypt-cert.test");
    // The relay passes nothing larger than the query, so a lookup through it is padded.
    let padding: u16 = 400;
    lookup[11] = 1;
    lookup.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
    lookup.extend_from_slice(&(padding + 4).to_be_bytes());
    lookup.extend_from_slice(&[0, 12]);
    lookup.extend_from_slice(&padding.to_be_bytes());
    lookup.resize(lookup.len() + usize::from(padding), 0);
    let server_provider = provider.clone();
    let (addr, _server) = fake_server(move |packet| {
        let real = server_provider.cert_txt_response(packet).unwrap();
        let mut other_id = real.clone();
        other_id[1] ^= 1;
        vec![other_id, real]
    });
    let answer = exchange(&open_relay(), addr, &lookup).expect("인증서 응답");
    assert_eq!(&answer[..2], &lookup[..2]);
    assert!(answer.windows(4).any(|window| window == b"DNSC"));
}

/// A target that answers every query with a sealed-looking packet as long as the query.
fn answering_target() -> (SocketAddr, UdpSocket) {
    fake_server(|packet| {
        let mut answer = RESOLVER_MAGIC.to_vec();
        answer.resize(packet.len(), 7);
        vec![answer]
    })
}

fn until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::yield_now();
    }
}

/// Waits until the relay thread has taken every query handed to it.
fn taken(relay: &Relay) {
    until(
        "릴레이 스레드가 넘긴 질의를 가져가지 않았습니다",
        || relay.shared.queued.load(Ordering::Relaxed) == 0,
    );
}

/// A query whose target never answers.
fn unanswered(
    silent: &UdpSocket,
    deadline: Instant,
    reply: impl FnOnce(&[u8]) + Send + 'static,
) -> Query {
    let forward = Forward {
        target: silent.local_addr().unwrap(),
        packet: vec![0x11; 256],
        kind: Kind::Query,
    };
    Query {
        socket: forward.open().unwrap(),
        forward,
        deadline,
        reply: Box::new(reply),
    }
}

#[test]
/// A slot keeps the wake-up its last query left.
fn a_query_ends_at_its_own_deadline_in_a_slot_used_before() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let relay = open_relay();
    let mut table = Table::new(&relay.shared, Poller::new().unwrap());
    let now = Instant::now();
    let [sooner, later] = [1, 2].map(|secs| now + Duration::from_secs(secs));
    table.admit(unanswered(&silent, sooner, |_| {}));
    table.remove(0);
    table.admit(unanswered(&silent, later, |_| {}));
    table.expire(sooner);
    assert_eq!(table.len(), 1, "앞 질의의 기한에 질의를 버렸습니다");
    table.expire(later);
    assert_eq!(table.len(), 0, "기한이 지난 질의를 계속 기다립니다");
}

#[test]
fn unanswered_queries_give_back_what_they_took_at_their_deadline() {
    static POOL: Pool = Pool::new(|| 64);
    let relay = Relay::start(|_target| true, upstream::left, Room::of(&POOL)).unwrap();
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let deadline = Instant::now() + Duration::from_millis(200);
    let waiting = Arc::new(());
    for _ in 0..8 {
        let waits = waiting.clone();
        let query = unanswered(&silent, deadline, move |_| drop(waits));
        relay.shared.queued.fetch_add(1, Ordering::Relaxed);
        relay.queue.send(query).map_err(drop).unwrap();
    }
    relay.shared.waker.wake();
    until(
        "답이 없는 질의를 기한이 지나도 놓지 않습니다",
        || Arc::strong_count(&waiting) == 1,
    );
    // Out of reach while the relay keeps the room eight queries took.
    until(
        "끝난 질의의 메모리를 돌려주지 않습니다",
        || Room::of(&POOL).fits(28),
    );
}

#[test]
fn a_query_that_cannot_be_sent_leaves_its_place_in_the_queue() {
    let relay = open_relay();
    let forward = Forward {
        target: ([127, 0, 0, 1], 9).into(),
        // Longer than a datagram may be.
        packet: vec![0x11; 1 << 16],
        kind: Kind::Query,
    };
    relay.send(forward, |_| {});
    assert_eq!(relay.shared.queued.load(Ordering::Relaxed), 0);
}

#[test]
/// A flood to silent targets cannot shut the relay: when no more fit, the query that has waited
/// longest gives way to the new one.
fn a_full_relay_lets_the_query_waiting_longest_go() {
    static FOR_TWO: Pool = Pool::new(|| 8);
    let relays = [
        Relay::start(|_target| true, || 2, Room::default()),
        Relay::start(|_target| true, upstream::left, Room::of(&FOR_TWO)),
    ];
    for relay in relays.map(Result::unwrap) {
        let (first, waiting) = (Arc::new(()), Arc::new(()));
        let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        for query in [&first, &waiting] {
            let query = query.clone();
            let target = silent.local_addr().unwrap();
            let forward = relay.accept(&wrap(target, &[0x11; 256])).unwrap();
            relay.send(forward, move |_| drop(query));
            taken(&relay);
        }
        let (answering, _server) = answering_target();
        assert!(
            exchange(&relay, answering, &[0x11; 256]).is_some(),
            "답하지 않는 대상이 릴레이를 막았습니다"
        );
        let waits = [first, waiting].map(|query| Arc::strong_count(&query) > 1);
        assert_eq!(
            waits,
            [false, true],
            "가장 오래 기다린 질의만 비켜야 합니다"
        );
    }
}

#[test]
/// While the relay thread is held up, no more queries are handed to it than fit, and the next one
/// is dropped before its socket opens.
fn a_stalled_relay_thread_is_handed_no_more_than_fit() {
    let (answering, _server) = answering_target();
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let relay = Relay::start(|_target| true, || 2, Room::default()).unwrap();
    let send = |target, reply: Box<dyn FnOnce(&[u8]) + Send>| {
        let forward = relay.accept(&wrap(target, &[0x11; 256])).unwrap();
        relay.send(forward, reply);
    };
    let (stalled, held) = std::sync::mpsc::channel();
    let (release, gate) = std::sync::mpsc::channel::<()>();
    send(
        answering,
        Box::new(move |_| {
            let _ = stalled.send(());
            let _ = gate.recv();
        }),
    );
    held.recv_timeout(Duration::from_secs(2))
        .expect("릴레이 스레드가 답을 넘기지 않았습니다");

    let (tx, answers) = std::sync::mpsc::channel();
    for _ in 0..2 {
        send(silent.local_addr().unwrap(), Box::new(|_| {}));
    }
    let over = tx.clone();
    send(
        answering,
        Box::new(move |_| {
            let _ = over.send("몫을 넘은 질의");
        }),
    );
    release.send(()).unwrap();
    taken(&relay);
    send(
        answering,
        Box::new(move |_| {
            let _ = tx.send("자리가 난 뒤의 질의");
        }),
    );
    assert_eq!(
        answers.recv_timeout(Duration::from_secs(2)),
        Ok("자리가 난 뒤의 질의"),
        "몫을 넘어 넘긴 질의가 소켓을 쥐었습니다"
    );
}

#[test]
fn the_relay_thread_ends_with_its_relay() {
    struct OnDrop<F: Fn()>(F);
    impl<F: Fn()> Drop for OnDrop<F> {
        fn drop(&mut self) {
            self.0();
        }
    }

    let shared = Arc::new(OnceLock::<Weak<Shared>>::new());
    let left = shared.clone();
    let ended = OnDrop(move || {
        until(
            "릴레이가 사라져도 스레드가 끝나지 않았습니다",
            || left.get().unwrap().strong_count() == 1,
        );
    });
    // Drops before the relay's other fields, so only what `Relay::drop` does can end the thread.
    let relay = Relay::new(move |_| {
        let _ = &ended;
        true
    })
    .unwrap();
    shared.set(Arc::downgrade(&relay.shared)).unwrap();
    until(
        "릴레이 스레드가 질의를 기다리지 않습니다",
        || relay.shared.parked.load(Ordering::Relaxed),
    );
    drop(relay);
}

#[test]
fn a_closed_target_port_ends_the_exchange_at_once() {
    // No other test here binds this address, so nothing takes the port while this one runs.
    let closed = onetdns_core::udp::bind(([127, 0, 0, 103], 0)).unwrap();
    let target = closed.local_addr().unwrap();
    drop(closed);
    let started = Instant::now();
    assert!(exchange(&open_relay(), target, &[0x11; 256]).is_none());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "닫힌 포트의 답을 시간 초과까지 기다렸습니다"
    );
}
