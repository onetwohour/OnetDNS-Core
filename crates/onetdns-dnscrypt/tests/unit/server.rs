use super::*;
use crate::testing::Answering;
use std::sync::mpsc::{self, Receiver};
use std::sync::Mutex;

#[test]
/// The budget is the DNS message length; magic, nonce, tag and padding to a multiple of 64 make
/// up the rest of the packet.
fn a_response_never_outgrows_the_query_that_asked_for_it() {
    for query_len in [132usize, 256, 324, 512, 1024, 1500, 4096, 65535] {
        let envelope = Envelope {
            budget: response_budget(query_len),
            key: Zeroizing::new([7; 32]),
            nonce: [0; CLIENT_NONCE_LEN],
        };
        let budget = envelope.budget;
        let mut packet = Vec::new();
        assert!(!envelope.seal(&vec![0; budget + 1], &mut packet));
        assert!(packet.is_empty());
        assert!(envelope.seal(&vec![0; budget], &mut packet));
        let packet = packet.len();
        assert!(packet + PAD_BLOCK > query_len, "{query_len}B 를 남겼습니다");
        assert!(
            packet <= query_len,
            "질의 {query_len}B 에 응답 {packet}B 는 증폭입니다 (예산 {budget})"
        );
    }
}

#[test]
fn each_answer_is_padded_and_has_a_nonce_of_its_own() {
    let packets = [PAD_BLOCK - 1, PAD_BLOCK, PAD_BLOCK].map(|len| {
        let mut packet = Vec::new();
        assert!(envelope().seal(&vec![0; len], &mut packet));
        packet
    });
    let lengths = packets
        .each_ref()
        .map(|packet| packet.len() - RESPONSE_OVERHEAD);
    assert_eq!(lengths, [PAD_BLOCK, 2 * PAD_BLOCK, 2 * PAD_BLOCK]);
    let nonce = |packet: &[u8]| packet[RESOLVER_MAGIC.len()..][..24].to_vec();
    assert_ne!(nonce(&packets[1]), nonce(&packets[2]));
}

#[test]
fn a_query_too_short_to_carry_an_answer_gets_no_budget() {
    for query_len in [0usize, 48, 100, 111] {
        assert_eq!(response_budget(query_len), 0, "{query_len}B");
    }
}

const QUERY: &[u8] =
    b"\x00\x09\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";

fn envelope() -> Envelope {
    Envelope {
        budget: 256,
        key: Zeroizing::new([7; 32]),
        nonce: [0; CLIENT_NONCE_LEN],
    }
}

fn query(src: SocketAddr) -> Query {
    Query {
        message: QUERY.into(),
        src,
        envelope: envelope(),
    }
}

/// The query itself, flagged as a response.
fn echo(query: &[u8]) -> Option<Vec<u8>> {
    let mut answer = query.to_vec();
    answer[2] |= 0x80;
    Some(answer)
}

/// True once `done` holds, false after five seconds.
fn eventually(done: impl Fn() -> bool) -> bool {
    let give_up = std::time::Instant::now() + Duration::from_secs(5);
    while !done() {
        if std::time::Instant::now() >= give_up {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

#[test]
/// A reader whose spares are all busy keeps what fits in its share of the receive buffer and
/// drops the rest, as a full buffer would; with no spare at all it resolves the query itself.
fn a_reader_drops_what_its_busy_spares_have_no_room_for() {
    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let (closed, _all_closed) = mpsc::channel();
    let socket = Arc::new(Socket {
        udp: onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
        _closed: closed,
    });
    let held = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handler = Arc::new(Answering::new({
        let (held, entered) = (held.clone(), entered.clone());
        move |query: &[u8]| {
            entered.fetch_add(1, Ordering::SeqCst);
            let (hold, released) = &*held;
            let hold = hold.lock().unwrap();
            let _ = released.wait_timeout_while(hold, Duration::from_secs(5), |hold| *hold);
            echo(query)
        }
    }));
    let src = client.local_addr().unwrap();
    let room = std::mem::size_of::<Query>() + QUERY.len();
    let mut out = Vec::new();
    let spares = Spares {
        socket,
        handler,
        drain_until: OnceLock::new(),
    };
    let spares = Pool::without_extras("test-spares", spares, room);

    answer_or_hand_off(&spares, QUERY, src, envelope(), &mut out);
    assert_eq!(
        entered.load(Ordering::SeqCst),
        1,
        "예비 워커가 하나도 없는데 리더가 직접 풀지 않았습니다"
    );

    *held.0.lock().unwrap() = true;
    let stay = Arc::new(AtomicBool::new(true));
    let lent = std::thread::spawn({
        let (spares, stay) = (spares.clone(), stay.clone());
        move || spares.serve(&mut Vec::new(), || stay.load(Ordering::SeqCst))
    });
    while let Err(Refused::Unserved(_)) = spares.submit_with(room, || query(src)) {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(eventually(|| entered.load(Ordering::SeqCst) == 2));
    let before = dropped();
    answer_or_hand_off(&spares, QUERY, src, envelope(), &mut out);
    answer_or_hand_off(&spares, QUERY, src, envelope(), &mut out);
    assert!(dropped() > before, "넘치는 질의를 세지 않았습니다");

    stay.store(false, Ordering::SeqCst);
    *held.0.lock().unwrap() = false;
    held.1.notify_all();
    lent.join().unwrap();
    assert_eq!(
        entered.load(Ordering::SeqCst),
        3,
        "자리에 든 질의만 풀어야 합니다"
    );
    assert_eq!(spares.close(None), 0);
}

#[test]
/// Once the readers stop, a spare answers what waits within the drain limit and drops the rest.
fn a_query_still_waiting_past_the_drain_limit_is_dropped() {
    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (closed, _all_closed) = mpsc::channel();
    let socket = Arc::new(Socket {
        udp: onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
        _closed: closed,
    });
    let spares = |drain_until| Spares {
        socket: socket.clone(),
        handler: Arc::new(Answering::new(echo)),
        drain_until,
    };
    let src = client.local_addr().unwrap();
    let mut buf = [0u8; 512];

    spares(OnceLock::from(Instant::now() + DRAIN_LIMIT)).run(&mut Vec::new(), query(src));
    assert!(
        client.recv_from(&mut buf).is_ok(),
        "유예 안에 꺼낸 질의에 답하지 않았습니다"
    );

    let before = dropped();
    spares(OnceLock::from(Instant::now())).run(&mut Vec::new(), query(src));
    assert!(
        dropped() > before,
        "유예가 지나 버린 질의를 세지 않았습니다"
    );
    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        client.recv_from(&mut buf).is_err(),
        "유예가 지난 질의에 답했습니다"
    );
}

fn ask_for_cert(allow: bool, drop: bool) -> bool {
    let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
    let server = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let handler = Arc::new(Answering {
        answer: echo,
        allow: Arc::new(AtomicBool::new(allow)),
        drop,
    });
    let thread = std::thread::spawn(move || {
        let _ = serve(provider, server, handler, None, 2, &worker_stop, || {});
    });

    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in "2.dnscrypt-cert.test".split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 16, 0, 1]);

    // Connected, so a datagram another test's server sends to a port this socket took over is
    // not taken for an answer.
    let client = onetdns_core::udp::connect(addr).unwrap();
    client.send(&query).unwrap();
    let wait = onetdns_core::udp::RecvWait::new(Duration::from_millis(700));
    wait.install(&client).unwrap();
    let mut buf = [0u8; 4096];
    let answered = wait.recv(&client, &mut buf).is_ok();
    stop.store(true, Ordering::Release);
    let _ = thread.join();
    answered
}

fn build_query(provider: &Provider, dns: &[u8], pad_to: usize) -> Vec<u8> {
    use x25519_dalek::{PublicKey, StaticSecret};

    let mut csk = [0u8; 32];
    onetdns_core::fill_random(&mut csk);
    let client_sk = StaticSecret::from(csk);
    let client_pk = PublicKey::from(&client_sk).to_bytes();
    let raw = client_sk
        .diffie_hellman(&PublicKey::from(provider.resolver_pk))
        .to_bytes();
    let shared = crate::box_beforenm(&raw);

    let mut client_nonce = [0u8; 12];
    onetdns_core::fill_random(&mut client_nonce);
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(&client_nonce);

    let mut padded = dns.to_vec();
    padded.push(0x80);
    while padded.len() < pad_to {
        padded.push(0);
    }
    let mut packet = Vec::new();
    packet.extend_from_slice(&provider.client_magic);
    packet.extend_from_slice(&client_pk);
    packet.extend_from_slice(&client_nonce);
    packet.extend_from_slice(&crate::testing::secretbox_seal(&shared, &nonce, &padded));
    packet
}

/// The budget `packet` opens with; None when it does not open as a query.
fn budget(provider: &Provider, packet: &[u8], over_udp: bool) -> Option<usize> {
    let largest = if over_udp { packet.len() } else { 65535 };
    match open(provider, &mut packet.to_vec(), largest, || true)? {
        Packet::Query(message, envelope) => {
            assert_eq!(message, QUERY);
            Some(envelope.budget)
        }
        Packet::Certificate(_) => None,
    }
}

#[test]
/// TCP sources are confirmed by the handshake, so answers keep their full size; shrinking them
/// would leave large answers no way through.
fn tcp_does_not_shrink_the_answer_to_the_query() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
    let packet = build_query(&provider, QUERY, 256);
    let udp = budget(&provider, &packet, true).expect("UDP 로 열려야 합니다");
    let tcp = budget(&provider, &packet, false).expect("TCP 로 열려야 합니다");
    assert!(
        udp < packet.len(),
        "UDP 예산 {udp}은 질의 {}보다 작아야 합니다",
        packet.len()
    );
    assert!(tcp > 4096, "TCP 예산 {tcp}이 질의 길이에 묶여 있습니다");
}

#[test]
/// Packets between the minimum header and the smallest answerable size can still decrypt, so
/// UDP must refuse them by length alone; TCP keeps answering them.
fn short_udp_queries_are_refused_before_they_reach_the_handler() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
    let shortest = HEADER_LEN + AEAD_TAG_LEN + QUERY.len() + 1;
    for pad_to in QUERY.len() + 1..=111 - HEADER_LEN - AEAD_TAG_LEN {
        let packet = build_query(&provider, QUERY, pad_to);
        assert!((shortest..=111).contains(&packet.len()));
        assert_eq!(budget(&provider, &packet, true), None, "{}B", packet.len());
    }
    let packet = build_query(&provider, QUERY, QUERY.len() + 1);
    assert!(
        budget(&provider, &packet, false).is_some(),
        "같은 패킷이 TCP 로는 열려야 합니다"
    );
}

/// A listener on loopback that echoes every query.
fn spawn_listener(
    provider: Provider,
    allow: Arc<AtomicBool>,
    relay: Option<Arc<Relay>>,
) -> (SocketAddr, Arc<AtomicBool>) {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let handler = Arc::new(Answering {
        answer: echo,
        allow,
        drop: false,
    });
    std::thread::spawn(move || serve(provider, socket, handler, relay, 2, &worker_stop, || {}));
    (addr, stop)
}

#[test]
/// The relay passes a sealed query on to an allowed target and its answer back; another target
/// or a client the gate refuses gets nothing.
fn the_listener_relays_anonymized_queries_to_allowed_targets() {
    let server = Provider::generate("2.dnscrypt-cert.server", 3_600);
    let cert = crate::client::Certificate::verify(
        &server.cert_bytes(),
        &server.provider_public_key(),
        crate::unix_now(),
    )
    .unwrap();
    let (server_addr, server_stop) = spawn_listener(server, Arc::new(AtomicBool::new(true)), None);
    let gate_open = Arc::new(AtomicBool::new(true));
    let (relay_addr, relay_stop) = spawn_listener(
        Provider::generate("2.dnscrypt-cert.relay", 3_600),
        gate_open.clone(),
        Some(Arc::new(
            Relay::new(move |target| target == server_addr).unwrap(),
        )),
    );

    let session = crate::client::Session::new(&cert).unwrap();
    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    let ask_padded = |target: SocketAddr, len: usize| {
        let (sealed, nonce) = session.seal(QUERY, len);
        client
            .send_to(&relay::wrap(target, &sealed), relay_addr)
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = client.recv_from(&mut buf).ok()?;
        session.open(&buf[..len], &nonce)
    };
    let ask = |target: SocketAddr| ask_padded(target, 512);

    let answer = ask(server_addr).expect("릴레이를 거친 응답");
    assert_eq!(&answer[..3], &[0x00, 0x09, 0x81]);
    assert!(
        ask_padded(server_addr, 4096).is_some(),
        "가장 큰 질의를 릴레이 헤더와 함께 받지 못했습니다"
    );
    let elsewhere = SocketAddr::new(server_addr.ip(), server_addr.port().wrapping_add(1));
    assert!(
        ask(elsewhere).is_none(),
        "허용하지 않은 대상으로 보냈습니다"
    );
    gate_open.store(false, Ordering::Relaxed);
    assert!(ask(server_addr).is_none(), "막힌 클라이언트를 중계했습니다");

    server_stop.store(true, Ordering::Release);
    relay_stop.store(true, Ordering::Release);
}

#[test]
/// The certificate lookup needs no encryption or authentication, answers with four times the
/// query size and bypasses the pipeline, so it has to be gated here.
fn the_certificate_lookup_answers_only_allowed_clients() {
    assert!(
        ask_for_cert(true, false),
        "허용된 클라이언트는 답을 받아야 합니다"
    );
    assert!(
        !ask_for_cert(false, false),
        "막힌 클라이언트에게 인증서를 내주면 안 됩니다"
    );
    assert!(
        !ask_for_cert(true, true),
        "주소로 버리는 클라이언트에게는 아무것도 보내면 안 됩니다"
    );
}

/// Answers on the reader, `long.` queries beyond any budget and the others with themselves.
struct Inline;

impl Handler for Inline {
    fn local(&self, query: &[u8], _: SocketAddr, _: usize) -> Local {
        if query[0] == 1 {
            return Local::Answer(vec![0; 1_000]);
        }
        Local::Answer(echo(query).unwrap())
    }

    fn resolve(&self, _: &[u8], _: SocketAddr, _: usize) -> Option<Vec<u8>> {
        None
    }

    fn allowed(&self, _: SocketAddr) -> bool {
        true
    }

    fn drops(&self, _: SocketAddr) -> bool {
        false
    }
}

#[test]
fn an_answer_over_udp_is_sent_whole_and_alone_or_not_at_all() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let cert = crate::client::Certificate::verify(
        &provider.cert_bytes(),
        &provider.provider_public_key(),
        crate::unix_now(),
    )
    .unwrap();
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let client = onetdns_core::udp::connect(socket.local_addr().unwrap()).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let serving = {
        let stop = stop.clone();
        std::thread::spawn(move || serve(provider, socket, Arc::new(Inline), None, 1, &stop, || {}))
    };
    let session = crate::client::Session::new(&cert).unwrap();
    let send = |first: u8| {
        let mut query = QUERY.to_vec();
        query[0] = first;
        let (sealed, nonce) = session.seal(&query, 256);
        client.send(&sealed).unwrap();
        nonce
    };
    send(1);
    let nonces = [2, 3].map(|first| (first, send(first)));
    let wait = onetdns_core::udp::RecvWait::new(Duration::from_secs(5));
    wait.install(&client).unwrap();
    for (first, nonce) in nonces {
        let mut buf = [0u8; 4096];
        let len = wait.recv(&client, &mut buf).unwrap();
        assert!(len <= 256);
        let answer = session.open(&buf[..len], &nonce).expect("봉인한 답");
        assert_eq!(answer[0], first);
    }
    stop.store(true, Ordering::Release);
    client.send(&[0]).unwrap();
    serving.join().unwrap().unwrap();
}

/// Leaves every query to `resolve`, which echoes it once the test lets it go.
struct Held {
    entered: Mutex<Sender<()>>,
    release: Mutex<Receiver<()>>,
}

impl Handler for Held {
    fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
        Local::Resolve
    }

    fn resolve(&self, query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
        self.entered.lock().unwrap().send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        echo(query)
    }

    fn allowed(&self, _src: SocketAddr) -> bool {
        true
    }

    fn drops(&self, _src: SocketAddr) -> bool {
        false
    }
}

#[test]
/// A successor reads the socket once this listener stops, so a query this one read is still its
/// to answer: the spare keeps the socket open, and `serve` waits for it.
fn a_query_read_before_shutdown_is_answered_before_serve_returns() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let cert = crate::client::Certificate::verify(
        &provider.cert_bytes(),
        &provider.provider_public_key(),
        crate::unix_now(),
    )
    .unwrap();
    let (entered, resolving) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let handler = Arc::new(Held {
        entered: Mutex::new(entered),
        release: Mutex::new(released),
    });
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let serving = {
        let stop = stop.clone();
        std::thread::spawn(move || serve(provider, socket, handler, None, 1, &stop, || {}))
    };

    let session = crate::client::Session::new(&cert).unwrap();
    let client = onetdns_core::udp::connect(addr).unwrap();
    let (sealed, nonce) = session.seal(QUERY, 256);
    client.send(&sealed).unwrap();
    resolving
        .recv_timeout(Duration::from_secs(5))
        .expect("예비 워커가 질의를 받지 않았습니다");

    stop.store(true, Ordering::Release);
    // Wakes the reader at once; it answers nothing to this and then ends.
    client.send(&[0]).unwrap();
    std::thread::sleep(SHUTDOWN_POLL * 2);
    assert!(
        !serving.is_finished(),
        "읽은 질의에 답하기 전에 serve 가 돌아왔습니다"
    );

    release.send(()).unwrap();
    let wait = onetdns_core::udp::RecvWait::new(Duration::from_secs(5));
    wait.install(&client).unwrap();
    let mut buf = [0u8; 4096];
    let len = wait
        .recv(&client, &mut buf)
        .expect("멈춘 뒤에도 읽은 질의의 답이 와야 합니다");
    let answer = session.open(&buf[..len], &nonce).expect("봉인한 답");
    assert_eq!(&answer[..3], &[0x00, 0x09, 0x81]);
    serving.join().unwrap().unwrap();
}
