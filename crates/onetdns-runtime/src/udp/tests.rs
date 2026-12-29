use std::time::Duration;

use super::*;
use onetdns_core::udp::DRAIN_LIMIT;
use onetdns_proto::{Edns, Name, Question, RecordType};

struct CountingWireHandler(AtomicU64);

impl Handler for CountingWireHandler {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn handle_udp_wire(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _now: Now,
    ) -> crate::WireDisposition {
        self.0.fetch_add(1, Ordering::Relaxed);
        crate::WireDisposition::Drop
    }
}

struct FormErrHandler;

impl Handler for FormErrHandler {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn handle_unparsable(&self, packet: &[u8], _ctx: &RequestCtx<'_>) -> Option<Message> {
        let mut response = Message::default();
        response.header.id = u16::from_be_bytes([packet[0], packet[1]]);
        response.header.response = true;
        response.header.rcode = 1;
        Some(response)
    }
}

#[test]
/// Without this the client gets no response, the failure RFC 8906 points out. Handler unit
/// tests cannot see this wiring, so the worker side is checked here.
fn an_unparsable_datagram_reaches_the_handler_instead_of_being_dropped() {
    // A header that announces two questions but carries one.
    let mut packet = vec![0u8; 12];
    packet[0..2].copy_from_slice(&0x0abcu16.to_be_bytes());
    packet[4..6].copy_from_slice(&2u16.to_be_bytes());
    packet.extend_from_slice(&[2, b'n', b's', 0, 0, 1, 0, 1]);
    assert!(Message::parse(&packet).is_err(), "대조군이 무효입니다");

    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    assert!(process_datagram(
        &FormErrHandler,
        &packet,
        "192.0.2.1:53000".parse().unwrap(),
        Now::read(),
        &mut writer,
    ));
    let response = Message::parse(&writer.buf).expect("응답을 읽지 못했습니다");
    assert_eq!(response.header.id, 0x0abc);
    assert_eq!(response.header.rcode, 1);
}

#[test]
fn udp_batch_shrinks_only_when_workers_outnumber_cpus() {
    assert_eq!(batch_size_for(1, 1), FULL_UDP_BATCH);
    assert_eq!(batch_size_for(4, 4), FULL_UDP_BATCH);
    assert_eq!(batch_size_for(5, 4), SHARED_UDP_BATCH);
    assert_eq!(batch_size_for(112, 28), SHARED_UDP_BATCH);
    assert_eq!(batch_size_for(1, 0), FULL_UDP_BATCH);
}

#[test]
fn oversized_udp_payload_is_dropped_before_the_wire_handler() {
    let handler = CountingWireHandler(AtomicU64::new(0));
    let packet = vec![0u8; MAX_UDP_REQUEST + 1];
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);

    assert!(!process_datagram(
        &handler,
        &packet,
        "192.0.2.1:53000".parse().unwrap(),
        Now::read(),
        &mut writer,
    ));
    assert_eq!(handler.0.load(Ordering::Relaxed), 0);

    let max_sized_packet = vec![0u8; MAX_UDP_REQUEST];
    assert!(!process_datagram(
        &handler,
        &max_sized_packet,
        "192.0.2.1:53000".parse().unwrap(),
        Now::read(),
        &mut writer,
    ));
    assert_eq!(handler.0.load(Ordering::Relaxed), 1);
}

#[test]
fn truncated_response_never_exceeds_negotiated_udp_limit() {
    let mut request = Message::default();
    request.header.id = 7;
    for index in 0..40 {
        request.questions.push(Question {
            name: Name::from_str(&format!(
                "question-{index:02}-aaaaaaaaaaaaaaaa.unique-{index:02}-bbbbbbbbbbbbbbbb"
            ))
            .unwrap(),
            qtype: RecordType::A,
            qclass: onetdns_proto::DnsClass::IN,
        });
    }
    let mut response = request.clone();
    response.header.response = true;
    response.answers = Vec::new();
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let wire = encode_limited(&request, &response, &mut writer);

    assert!(wire.len() <= 512);
    let parsed = Message::parse(wire).unwrap();
    assert!(parsed.header.truncated);
    assert!(parsed.questions.is_empty(), "과대 question section 제거");
}

#[test]
fn a_response_that_fits_goes_out_whole() {
    let request = Message::query(5, Name::from_str("fits.example").unwrap(), RecordType::A);
    let mut response = request.clone();
    response.header.response = true;
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let wire = encode_limited(&request, &response, &mut writer);
    assert_eq!(wire, response.try_encode().unwrap());
}

#[test]
fn truncated_response_preserves_small_opt() {
    let mut request = Message::query(9, Name::from_str("large.example").unwrap(), RecordType::A);
    request.additionals.push(
        Edns {
            udp_payload: 1232,
            dnssec_ok: true,
            ..Default::default()
        }
        .try_to_record()
        .unwrap(),
    );
    let mut response = request.clone();
    response.header.response = true;
    response.header.truncated = false;
    response.additionals.push(onetdns_proto::Record::new(
        Name::root(),
        0,
        onetdns_proto::RData::Unknown(16, vec![0; 2000]),
    ));
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    encode_limited(&request, &response, &mut writer);

    assert!(writer.buf.len() <= 1232);
    let parsed = Message::parse(&writer.buf).unwrap();
    assert!(parsed.header.truncated);
    assert!(parsed.opt().is_some(), "작은 OPT 협상 정보 유지");
}

#[test]
/// The SERVFAIL keeps the RA the handler set, since it says what the server offers.
fn invalid_internal_response_never_emits_an_empty_datagram() {
    let request = Message::query(
        11,
        Name::from_str("invalid.example").unwrap(),
        RecordType::A,
    );
    for recursion_available in [false, true] {
        let mut response = request.clone();
        response.header.response = true;
        response.header.recursion_available = recursion_available;
        response.header.rcode = 0x1fff;
        let mut writer = Writer::with_limit(SERVER_UDP_MAX);

        let wire = encode_limited(&request, &response, &mut writer);

        assert!(wire.len() <= 512);
        let parsed = Message::parse(wire).unwrap();
        assert!(parsed.header.response && !parsed.header.truncated);
        assert_eq!(parsed.header.rcode, onetdns_proto::ResponseCode::ServFail.0);
        assert_eq!(
            parsed.header.recursion_available, recursion_available,
            "the SERVFAIL changed RA"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_batch_receiver_rejects_truncated_payload_or_control_data() {
    assert!(!batch::received_message_is_truncated(0));
    assert!(batch::received_message_is_truncated(libc::MSG_TRUNC));
    assert!(batch::received_message_is_truncated(libc::MSG_CTRUNC));
    assert!(batch::received_message_is_truncated(
        libc::MSG_TRUNC | libc::MSG_CTRUNC
    ));
}

#[cfg(unix)]
struct FullReactor {
    room: AtomicBool,
    rounds: AtomicU64,
    submitted: AtomicU64,
}

#[cfg(unix)]
impl Handler for FullReactor {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn begin_round(&self) {
        self.rounds.fetch_add(1, Ordering::SeqCst);
    }

    fn reactor_active(&self) -> bool {
        true
    }

    fn reactor_has_capacity(&self) -> bool {
        self.room.load(Ordering::SeqCst)
    }

    fn reactor_submit(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _now: Instant,
    ) -> crate::ReactorDisposition {
        self.submitted.fetch_add(1, Ordering::SeqCst);
        crate::ReactorDisposition::Submitted
    }
}

#[cfg(unix)]
#[test]
/// A full reactor leaves queries queued in the socket. Polling the listener for them anyway
/// returns at once, and the worker spins on a core the other workers share.
fn a_full_reactor_waits_for_room_instead_of_spinning() {
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let sock = onetdns_core::udp::bind(local).unwrap();
    let addr = sock.local_addr().unwrap();
    let handler = Arc::new(FullReactor {
        room: AtomicBool::new(false),
        rounds: AtomicU64::new(0),
        submitted: AtomicU64::new(0),
    });
    let shutdown = Arc::new(AtomicBool::new(false));
    let queue = fallbacks(
        sock.try_clone().unwrap(),
        1,
        handler.clone(),
        &Arc::default(),
    )
    .unwrap();
    let worker = std::thread::spawn({
        let (handler, shutdown) = (handler.clone(), shutdown.clone());
        move || reactor_worker(&sock, handler.as_ref(), &shutdown, &queue)
    });
    let query = Message::query(1, Name::from_str("full.example").unwrap(), RecordType::A);
    let client = onetdns_core::udp::bind(local).unwrap();
    client.send_to(&query.try_encode().unwrap(), addr).unwrap();

    // The default deadline wakes the loop every 50 ms, so a pause takes a few rounds; spinning
    // takes tens of thousands.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let rounds = handler.rounds.load(Ordering::SeqCst);
    assert!(
        rounds < 50,
        "자리가 없는 동안 루프를 {rounds}번 돌았습니다. 기다리지 않고 헛돕니다"
    );
    assert_eq!(handler.submitted.load(Ordering::SeqCst), 0);

    handler.room.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while handler.submitted.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "자리가 생긴 뒤에도 쌓인 질의를 받지 않았습니다"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    shutdown.store(true, Ordering::SeqCst);
    worker.join().unwrap();
}

/// Has work left until it has been driven `DRAIN_ROUNDS` times since the stop, and polls nothing.
#[cfg(unix)]
struct DrainingReactor {
    shutdown: Arc<AtomicBool>,
    drained: AtomicU64,
}

#[cfg(unix)]
const DRAIN_ROUNDS: u64 = 20;

#[cfg(unix)]
impl Handler for DrainingReactor {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn reactor_active(&self) -> bool {
        true
    }

    fn reactor_busy(&self) -> bool {
        self.drained.load(Ordering::SeqCst) < DRAIN_ROUNDS
    }

    fn reactor_tick(&self, _now: Instant, _send: &mut dyn FnMut(std::net::SocketAddr, &[u8])) {
        if self.shutdown.load(Ordering::SeqCst) {
            self.drained.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn reactor_deadline_ms(&self, _now: Instant) -> i32 {
        1
    }
}

#[cfg(unix)]
#[test]
/// At a stop the worker drives the reactor while it has work, though it polls nothing, and leaves
/// once it has none rather than at the drain limit.
fn the_drain_lasts_while_the_reactor_has_work() {
    let sock = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(DrainingReactor {
        shutdown: shutdown.clone(),
        drained: AtomicU64::new(0),
    });
    let queue = fallbacks(
        sock.try_clone().unwrap(),
        1,
        handler.clone(),
        &Arc::default(),
    )
    .unwrap();
    let worker = std::thread::spawn({
        let (handler, shutdown) = (handler.clone(), shutdown.clone());
        move || reactor_worker(&sock, handler.as_ref(), &shutdown, &queue)
    });
    std::thread::sleep(std::time::Duration::from_millis(10));
    let stopped = Instant::now();
    shutdown.store(true, Ordering::SeqCst);
    worker.join().unwrap();
    assert!(
        handler.drained.load(Ordering::SeqCst) >= DRAIN_ROUNDS,
        "할 일이 남았는데 비우기를 멈췄습니다"
    );
    assert!(
        stopped.elapsed() < DRAIN_LIMIT,
        "할 일이 끝났는데 비우기 시한까지 기다렸습니다"
    );
}

thread_local! {
    /// Servers bound on this thread start no spare, so a reader with no worker lent to its queue
    /// resolves what it holds itself.
    pub(super) static WITHOUT_SPARES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A server whose `workers` workers all read one loopback socket, and a client for it.
fn server<H: Handler>(
    handler: Arc<H>,
    workers: usize,
    reactor: bool,
) -> (crate::Server, UdpSocket, std::net::SocketAddr) {
    // Port 0 gets a single socket whatever the worker count.
    let server = crate::Server::bind(LOOPBACK, handler, config(workers, reactor)).unwrap();
    let addr = server.udp_addr().unwrap();
    (server, loopback_client(), addr)
}

const LOOPBACK: std::net::SocketAddr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::LOCALHOST,
    0,
));

fn config(workers: usize, reactor: bool) -> crate::ServerConfig {
    crate::ServerConfig {
        tcp: false,
        udp_workers: workers,
        pin_cores: false,
        poll_interval: std::time::Duration::from_millis(100),
        udp_reactor: reactor,
        ..Default::default()
    }
}

fn loopback_client() -> UdpSocket {
    let client = onetdns_core::udp::bind(LOOPBACK).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    client
}

fn query_wire(id: u16, name: &str) -> Vec<u8> {
    let query = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
    query.try_encode().unwrap()
}

/// Answers `packet` with itself, the response bit set.
#[cfg(unix)]
fn echo(packet: &[u8], out: &mut Writer) -> crate::ReactorDisposition {
    out.clear();
    out.push_bytes(packet);
    out.buf[2] |= 0x80;
    crate::ReactorDisposition::Respond
}

/// Answers every query on the reactor path and notes the threads that run the reactor loop.
#[cfg(unix)]
#[derive(Default)]
struct EchoReactor {
    loops: std::sync::Mutex<std::collections::HashSet<std::thread::ThreadId>>,
}

#[cfg(unix)]
impl Handler for EchoReactor {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn reactor_active(&self) -> bool {
        true
    }

    fn reactor_has_capacity(&self) -> bool {
        self.loops
            .lock()
            .unwrap()
            .insert(std::thread::current().id());
        true
    }

    fn reactor_submit(
        &self,
        packet: &[u8],
        _ctx: &RequestCtx<'_>,
        out: &mut Writer,
        _now: Instant,
    ) -> crate::ReactorDisposition {
        echo(packet, out)
    }
}

#[cfg(unix)]
#[test]
/// The reactor never waits on upstreams, so one loop keeps up with a socket; the socket's other
/// workers would only wake for every datagram.
fn one_worker_per_socket_drives_the_reactor() {
    let handler = Arc::new(EchoReactor::default());
    let (server, client, addr) = server(handler.clone(), 3, true);
    for id in 0..20 {
        client
            .send_to(&query_wire(id, "spare.example"), addr)
            .unwrap();
        client.recv_from(&mut [0u8; 512]).unwrap();
    }
    server.shutdown();
    let loops = handler.loops.lock().unwrap().len();
    assert_eq!(
        loops, 1,
        "소켓 하나를 읽는 워커 {loops}개가 리액터 루프를 돌았습니다"
    );
}

#[cfg(unix)]
#[test]
/// A handed-over reuseport group may hold more sockets than this process has workers, and the
/// group keeps routing datagrams to every one of them.
fn every_handed_over_socket_is_read() {
    let handler = Arc::new(EchoReactor::default());
    let udp: Vec<UdpSocket> = (0..2)
        .map(|_| onetdns_core::udp::bind(LOOPBACK).unwrap())
        .collect();
    let addrs: Vec<_> = udp.iter().map(|sock| sock.local_addr().unwrap()).collect();
    let sockets = crate::ServerSockets {
        udp,
        ..Default::default()
    };
    let server = crate::Server::serve(sockets, handler.clone(), config(1, true)).unwrap();
    let client = loopback_client();
    let mut answered = 0;
    for (id, addr) in (0u16..).zip(&addrs) {
        client
            .send_to(&query_wire(id, "group.example"), addr)
            .unwrap();
        answered += usize::from(client.recv_from(&mut [0u8; 512]).is_ok());
    }
    server.shutdown();
    assert_eq!(
        answered, 2,
        "넘겨받은 소켓 2개 가운데 {answered}개만 질의에 답했습니다"
    );
    assert_eq!(handler.loops.lock().unwrap().len(), 2);
}

/// Takes every query on the reactor path and answers it when the round ends, as an exchange that
/// finished then would be.
#[cfg(unix)]
#[derive(Default)]
struct HeldReactor {
    held: std::sync::Mutex<Vec<(std::net::SocketAddr, Vec<u8>)>>,
}

#[cfg(unix)]
impl Handler for HeldReactor {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn reactor_active(&self) -> bool {
        true
    }

    fn reactor_has_capacity(&self) -> bool {
        true
    }

    fn reactor_submit(
        &self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _now: Instant,
    ) -> crate::ReactorDisposition {
        self.held.lock().unwrap().push((ctx.src, packet.to_vec()));
        crate::ReactorDisposition::Submitted
    }

    fn reactor_tick(&self, _now: Instant, send: &mut dyn FnMut(std::net::SocketAddr, &[u8])) {
        for (client, mut packet) in self.held.lock().unwrap().drain(..) {
            packet[2] |= 0x80;
            send(client, &packet);
        }
    }
}

#[cfg(unix)]
#[test]
/// The reactor answers a query when its exchange ends, after it took the query.
fn an_answer_the_reactor_finishes_later_goes_out() {
    let (server, client, addr) = server(Arc::new(HeldReactor::default()), 1, true);
    for id in 0..3 {
        client
            .send_to(&query_wire(id, "held.example"), addr)
            .unwrap();
        let mut answer = [0u8; 512];
        let (_, from) = client
            .recv_from(&mut answer)
            .expect("리액터가 끝낸 교환의 답이 나가지 않았습니다");
        assert_eq!(from, addr);
        assert_eq!(answer[..2], id.to_be_bytes());
        assert_ne!(answer[2] & 0x80, 0, "질의가 답으로 표시되지 않았습니다");
    }
    server.shutdown();
}

/// Keeps the reader of the socket, worker 0, in its synchronous loop while its spares wait for
/// work, as between a config switch and the reader's next receive.
#[cfg(unix)]
#[derive(Default)]
struct ReaderAside {
    reader_asked: AtomicBool,
    /// How often each spare asked whether the reactor runs.
    spares_asked: std::sync::Mutex<std::collections::HashMap<std::thread::ThreadId, usize>>,
}

#[cfg(unix)]
impl Handler for ReaderAside {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn reactor_active(&self) -> bool {
        let thread = std::thread::current();
        if thread.name() == Some("onetdns-udp-0") {
            self.reader_asked.store(true, Ordering::SeqCst);
            return false;
        }
        *self
            .spares_asked
            .lock()
            .unwrap()
            .entry(thread.id())
            .or_default() += 1;
        true
    }
}

#[cfg(unix)]
#[test]
/// A spare waits for work without a period. Its reader wakes it on leaving the reactor loop, but a
/// reader in its synchronous loop at the stop leaves without waking it, so the stop itself must.
fn a_stop_wakes_the_spares_waiting_for_work() {
    let handler = Arc::new(ReaderAside::default());
    let (server, _, _) = server(handler.clone(), 3, true);
    // A spare asks once before it lends itself to the queue and again before it waits for work.
    let lent = || {
        let asked = handler.spares_asked.lock().unwrap();
        let waiting = asked.values().filter(|&&times| times >= 2).count();
        handler.reader_asked.load(Ordering::SeqCst) && waiting == 2
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while !lent() {
        assert!(
            Instant::now() < deadline,
            "예비 워커가 대기열에 스레드를 빌려주지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let stopping = std::thread::spawn(move || server.shutdown());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !stopping.is_finished() {
        assert!(
            Instant::now() < deadline,
            "멈춤 신호가 일을 기다리는 예비 워커에 닿지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Panics on a query for `panic.example` and in its first pass over the exchanges.
#[cfg(unix)]
#[derive(Default)]
struct PanickyReactor {
    passes: AtomicU64,
}

#[cfg(unix)]
impl Handler for PanickyReactor {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn reactor_active(&self) -> bool {
        true
    }

    fn reactor_has_capacity(&self) -> bool {
        true
    }

    fn reactor_submit(
        &self,
        packet: &[u8],
        _ctx: &RequestCtx<'_>,
        out: &mut Writer,
        _now: Instant,
    ) -> crate::ReactorDisposition {
        if packet.windows(6).any(|label| label == b"\x05panic") {
            panic!("crafted query");
        }
        echo(packet, out)
    }

    fn reactor_tick(&self, _now: Instant, _send: &mut dyn FnMut(std::net::SocketAddr, &[u8])) {
        if self.passes.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("crafted reply");
        }
    }
}

#[cfg(unix)]
#[test]
/// One loop serves the whole socket, so a panic must cost only the query or the pass that
/// raised it.
fn a_panic_in_the_reactor_loop_spares_the_socket() {
    let handler = Arc::new(PanickyReactor::default());
    let (server, client, addr) = server(handler.clone(), 1, true);
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while handler.passes.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "리액터 루프가 돌지 않았습니다");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    client
        .send_to(&query_wire(1, "panic.example"), addr)
        .unwrap();
    client
        .send_to(&query_wire(2, "healthy.example"), addr)
        .unwrap();
    let mut wire = [0u8; 512];
    let answer = client.recv_from(&mut wire);
    server.shutdown();
    let (n, _) = answer.expect("패닉 뒤에 소켓이 질의에 답하지 않았습니다");
    assert_eq!(Message::parse(&wire[..n]).unwrap().header.id, 2);
}

/// Waits on `slow.example` until `open` is called, as on an upstream, and answers the rest at
/// once. Its reactor leaves `slow.example` to the synchronous path and answers the rest.
#[derive(Default)]
struct SlowFallback {
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
    /// Slow queries that began to wait.
    entered: std::sync::atomic::AtomicUsize,
}

impl SlowFallback {
    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

fn is_slow(packet: &[u8]) -> bool {
    packet.windows(5).any(|label| label == b"\x04slow")
}

impl Handler for SlowFallback {
    fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message> {
        if ctx.raw.is_some_and(is_slow) {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let open = self.open.lock().unwrap();
            let wait = std::time::Duration::from_secs(5);
            drop(self.opened.wait_timeout_while(open, wait, |open| !*open));
        }
        let mut response = request.clone();
        response.header.response = true;
        Some(response)
    }

    #[cfg(unix)]
    fn reactor_active(&self) -> bool {
        true
    }

    #[cfg(unix)]
    fn reactor_has_capacity(&self) -> bool {
        true
    }

    #[cfg(unix)]
    fn reactor_submit(
        &self,
        packet: &[u8],
        _ctx: &RequestCtx<'_>,
        out: &mut Writer,
        _now: Instant,
    ) -> crate::ReactorDisposition {
        if is_slow(packet) {
            return crate::ReactorDisposition::Fallback;
        }
        echo(packet, out)
    }
}

#[test]
/// The synchronous path may wait on an upstream, so no reader waits along: a single worker reads,
/// and its queue starts a spare for each query the others are busy with.
fn a_slow_query_leaves_the_socket_answering() {
    for reactor in [false, true] {
        let handler = Arc::new(SlowFallback::default());
        let (server, client, addr) = server(handler.clone(), 1, reactor);
        client
            .send_to(&query_wire(1, "slow.example"), addr)
            .unwrap();
        client
            .send_to(&query_wire(2, "fast.example"), addr)
            .unwrap();
        let mut wire = [0u8; 512];
        let mut answered = || {
            let (n, _) = client.recv_from(&mut wire).ok()?;
            Some(Message::parse(&wire[..n]).ok()?.header.id)
        };
        let first = answered();
        handler.open();
        let second = answered();
        server.shutdown();
        assert_eq!(
            first,
            Some(2),
            "리액터 {reactor}: 느린 질의가 소켓을 막았습니다"
        );
        assert_eq!(
            second,
            Some(1),
            "리액터 {reactor}: 느린 질의에 답하지 않았습니다"
        );
    }
}

/// What a reader does with `packet` from `client`: true when `writer` holds an answer to send.
fn answer_or_hold_from(
    handler: &SlowFallback,
    packet: &[u8],
    client: &UdpSocket,
    writer: &mut Writer,
    fallbacks: &Arc<Fallbacks>,
) -> bool {
    let ctx = RequestCtx {
        src: client.local_addr().unwrap(),
        transport: Transport::Do53Udp,
        raw: Some(packet),
        auth_identity: None,
    };
    answer_or_hold(handler, packet, &ctx, Now::read(), writer, fallbacks)
}

#[test]
/// A query held for a spare is answered through the reader's socket by a thread the queue starts.
fn a_held_query_is_answered_by_a_started_spare() {
    let handler = Arc::new(SlowFallback::default());
    let sock = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let fallbacks = fallbacks(sock, 1, handler.clone(), &Arc::default()).unwrap();
    let client = loopback_client();
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let query = query_wire(1, "fast.example");
    assert!(!answer_or_hold_from(
        &handler,
        &query,
        &client,
        &mut writer,
        &fallbacks
    ));
    let mut wire = [0u8; 512];
    let (n, _) = client
        .recv_from(&mut wire)
        .expect("띄운 spare 가 답하지 않았습니다");
    assert_eq!(Message::parse(&wire[..n]).unwrap().header.id, 1);
    assert_eq!(fallbacks.close(None), 0);
}

#[test]
/// While every spare is busy the queue holds no more than its share of the socket's receive buffer,
/// as the kernel would, and counts what it drops. A reader no spare can serve holds the query for
/// itself, to resolve once it has let go of the socket.
fn fallbacks_beyond_the_receive_buffer_are_dropped() {
    let handler = Arc::new(SlowFallback::default());
    let sock = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let slow = query_wire(1, "slow.example");
    let spares = Spares::new(sock, handler.clone(), Arc::default());
    let fallbacks = Pool::without_extras("test-fallbacks", spares, Fallback::bytes(slow.len()));
    let client = loopback_client();
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    assert!(
        !answer_or_hold_from(
            &handler,
            &query_wire(2, "fast.example"),
            &client,
            &mut writer,
            &fallbacks
        ),
        "받을 spare 가 없는데 리더가 소켓을 쥔 채 질의를 풀었습니다"
    );
    serve_owed(&fallbacks);
    let mut wire = [0u8; 512];
    let (n, _) = client
        .recv_from(&mut wire)
        .expect("리더가 맡아 둔 질의에 답하지 않았습니다");
    assert_eq!(Message::parse(&wire[..n]).unwrap().header.id, 2);

    let stay = Arc::new(AtomicBool::new(true));
    let lent = std::thread::spawn({
        let (fallbacks, stay) = (fallbacks.clone(), stay.clone());
        move || {
            let mut writer = fallbacks.work().local();
            fallbacks.serve(&mut writer, || stay.load(Ordering::SeqCst));
        }
    });
    let src = client.local_addr().unwrap();
    let held = || Fallback {
        packet: slow.as_slice().into(),
        src,
    };
    while let Err(Refused::Unserved(_)) = fallbacks.submit_with(Fallback::bytes(slow.len()), held) {
        std::thread::sleep(Duration::from_millis(1));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while handler.entered.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "spare 가 질의를 받지 않았습니다");
        std::thread::sleep(Duration::from_millis(1));
    }
    let dropped = fallbacks_dropped();
    for _ in 0..2 {
        assert!(!answer_or_hold_from(
            &handler,
            &slow,
            &client,
            &mut writer,
            &fallbacks
        ));
    }
    assert!(
        fallbacks_dropped() > dropped,
        "넘치는 질의를 세지 않았습니다"
    );

    stay.store(false, Ordering::SeqCst);
    handler.open();
    lent.join().unwrap();
    assert_eq!(
        handler.entered.load(Ordering::SeqCst),
        2,
        "자리에 든 질의만 풀어야 합니다"
    );
    assert_eq!(fallbacks.close(None), 0);
}

#[test]
/// At shutdown a held query is still answered within the drain limit. Once it passes, a held query
/// is dropped unresolved, and one that was resolving goes unanswered.
fn a_held_query_is_dropped_once_the_drain_limit_passes() {
    let sock = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let handler = Arc::new(SlowFallback::default());
    let spares = |until: &Arc<OnceLock<Instant>>| {
        Spares::new(sock.try_clone().unwrap(), handler.clone(), until.clone())
    };
    let at = |until: Instant| Arc::new(OnceLock::from(until));
    let client = loopback_client();
    let src = client.local_addr().unwrap();
    let held = |id, name| Fallback {
        packet: query_wire(id, name).into(),
        src,
    };
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut wire = [0u8; 512];

    spares(&at(Instant::now() + DRAIN_LIMIT)).run(&mut writer, held(1, "fast.example"));
    let (n, _) = client
        .recv_from(&mut wire)
        .expect("유예 안에 꺼낸 질의에 답하지 않았습니다");
    assert_eq!(Message::parse(&wire[..n]).unwrap().header.id, 1);

    let dropped = fallbacks_dropped();
    spares(&at(Instant::now())).run(&mut writer, held(2, "slow.example"));
    assert_eq!(
        handler.entered.load(Ordering::SeqCst),
        0,
        "유예가 지난 질의를 해석했습니다"
    );
    assert!(
        fallbacks_dropped() > dropped,
        "유예가 지나 버린 질의를 세지 않았습니다"
    );

    // The stop sets the deadline while the query resolves, and it passes before the answer.
    let until = Arc::new(OnceLock::new());
    let crossing = spares(&until);
    let dropped = fallbacks_dropped();
    std::thread::scope(|scope| {
        let query = held(3, "slow.example");
        let thread = scope.spawn(|| crossing.run(&mut Writer::with_limit(SERVER_UDP_MAX), query));
        let deadline = Instant::now() + Duration::from_secs(5);
        while handler.entered.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "spare 가 질의를 받지 않았습니다");
            std::thread::sleep(Duration::from_millis(1));
        }
        until.set(Instant::now()).unwrap();
        handler.open();
        thread.join().unwrap();
    });
    assert!(
        fallbacks_dropped() > dropped,
        "해석하는 사이 유예가 지난 답을 세지 않았습니다"
    );
    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        client.recv_from(&mut wire).is_err(),
        "유예가 지난 질의에 답했습니다"
    );
}

#[test]
/// A reader no spare serves answers what it held for itself, and resolves it without its handle on
/// the socket: a stop leaves it at the drain deadline as it leaves a spare, the port is free, and
/// the answer never goes out.
fn a_reader_resolving_what_it_held_is_left_behind() {
    let modes = if cfg!(unix) {
        vec![false, true]
    } else {
        vec![false]
    };
    for reactor in modes {
        let handler = Arc::new(SlowFallback::default());
        WITHOUT_SPARES.set(true);
        let (server, client, addr) = server(handler.clone(), 1, reactor);
        WITHOUT_SPARES.set(false);
        client
            .send_to(&query_wire(1, "fast.example"), addr)
            .unwrap();
        let mut wire = [0u8; 512];
        let answered = client.recv_from(&mut wire);
        assert!(
            answered.is_ok(),
            "리액터 {reactor}: 리더가 맡아 둔 질의에 답하지 않았습니다"
        );
        client
            .send_to(&query_wire(2, "slow.example"), addr)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while handler.entered.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < deadline,
                "리액터 {reactor}: 리더가 질의를 풀지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let dropped = fallbacks_dropped();
        let stopped = Instant::now();
        server.shutdown();
        let took = stopped.elapsed();
        let rebound = onetdns_core::udp::bind(addr);
        handler.open();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let late = client.recv_from(&mut wire);
        assert!(
            took < DRAIN_LIMIT + Duration::from_millis(500),
            "리액터 {reactor}: 멈춤이 {took:?} 걸렸습니다"
        );
        assert!(
            rebound.is_ok(),
            "리액터 {reactor}: 기한이 지나도 소켓을 놓지 않았습니다: {rebound:?}"
        );
        assert!(late.is_err(), "리액터 {reactor}: 기한 뒤에 답했습니다");
        let deadline = Instant::now() + Duration::from_secs(5);
        while fallbacks_dropped() == dropped {
            assert!(
                Instant::now() < deadline,
                "리액터 {reactor}: 기한 뒤에 버린 답을 세지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[test]
/// A spare still resolving at the drain deadline holds up neither the stop nor the port, and its
/// answer never goes out, whether the queue started it or a reactor's worker lent itself.
fn a_spare_resolving_past_the_drain_deadline_is_left_behind() {
    let modes = if cfg!(unix) {
        vec![(1, false), (2, true)]
    } else {
        vec![(1, false)]
    };
    for (workers, reactor) in modes {
        let handler = Arc::new(SlowFallback::default());
        let (server, client, addr) = server(handler.clone(), workers, reactor);
        client
            .send_to(&query_wire(1, "slow.example"), addr)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while handler.entered.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "spare 가 질의를 받지 않았습니다");
            std::thread::sleep(Duration::from_millis(1));
        }
        let dropped = fallbacks_dropped();
        let stopped = Instant::now();
        server.shutdown();
        let took = stopped.elapsed();
        let rebound = onetdns_core::udp::bind(addr);
        handler.open();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let late = client.recv_from(&mut [0u8; 512]);
        assert!(
            took < DRAIN_LIMIT + Duration::from_millis(500),
            "리액터 {reactor}: 멈춤이 {took:?} 걸렸습니다"
        );
        assert!(
            rebound.is_ok(),
            "리액터 {reactor}: 기한이 지나도 소켓을 놓지 않았습니다: {rebound:?}"
        );
        assert!(late.is_err(), "리액터 {reactor}: 기한 뒤에 답했습니다");
        let deadline = Instant::now() + Duration::from_secs(5);
        while fallbacks_dropped() == dropped {
            assert!(
                Instant::now() < deadline,
                "리액터 {reactor}: 기한 뒤에 버린 답을 세지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
