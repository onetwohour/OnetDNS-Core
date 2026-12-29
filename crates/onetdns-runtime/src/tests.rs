use super::*;
use onetdns_proto::{Name, RData, Record, RecordType, ResponseCode, Writer};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::atomic::AtomicUsize;
use std::sync::{mpsc, Mutex};
use std::time::Instant;

struct EchoA {
    threads: Mutex<HashSet<std::thread::ThreadId>>,
}

impl EchoA {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            threads: Mutex::new(HashSet::new()),
        })
    }
}

impl Handler for EchoA {
    fn handle(&self, request: &Message, _ctx: &RequestCtx) -> Option<Message> {
        self.threads
            .lock()
            .unwrap()
            .insert(std::thread::current().id());
        let q = request.questions.first()?;
        let mut resp = Message::default();
        resp.header.id = request.header.id;
        resp.header.response = true;
        resp.header.recursion_desired = request.header.recursion_desired;
        resp.header.recursion_available = true;
        resp.header.rcode = ResponseCode::NoError.0;
        resp.questions = request.questions.clone();
        if q.qtype == RecordType::A {
            resp.answers.push(Record::new(
                q.name.clone(),
                300,
                RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            ));
        }
        Some(resp)
    }
}

struct TcpWireOnly {
    slow_calls: AtomicUsize,
}

impl Handler for TcpWireOnly {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx) -> Option<Message> {
        self.slow_calls.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn handle_tcp_wire(
        &self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        out: &mut Writer,
        _now: Now,
    ) -> WireDisposition {
        assert_eq!(ctx.transport, Transport::Do53Tcp);
        out.clear();
        out.push_bytes(packet);
        out.buf[2] |= 0x80;
        WireDisposition::Respond
    }
}

fn test_cfg() -> ServerConfig {
    ServerConfig {
        udp_workers: 1,
        tcp_acceptors: 1,
        pin_cores: false,
        poll_interval: Duration::from_millis(100),
        ..Default::default()
    }
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn query_bytes(id: u16, name: &str) -> Vec<u8> {
    Message::query(id, Name::from_str(name).unwrap(), RecordType::A)
        .try_encode()
        .unwrap()
}

struct WaitsForTheClientInEndRound {
    client_got_response: Mutex<mpsc::Receiver<()>>,
    first_round: Mutex<Option<bool>>,
}

impl Handler for WaitsForTheClientInEndRound {
    fn handle(&self, request: &Message, ctx: &RequestCtx) -> Option<Message> {
        EchoA::new().handle(request, ctx)
    }

    fn end_round(&self) {
        let mut first = self.first_round.lock().unwrap();
        if first.is_none() {
            let got = self
                .client_got_response
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(2));
            *first = Some(got.is_ok());
        }
    }
}

#[test]
fn udp_worker_sends_the_responses_before_ending_the_round() {
    let (got_response, client_got_response) = mpsc::channel();
    let handler = Arc::new(WaitsForTheClientInEndRound {
        client_got_response: Mutex::new(client_got_response),
        first_round: Mutex::new(None),
    });
    let server = Server::bind(local(0), handler.clone(), test_cfg()).unwrap();
    let client = onetdns_core::udp::bind(local(0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    client
        .send_to(
            &query_bytes(0x5151, "a.example.com"),
            server.udp_addr().unwrap(),
        )
        .unwrap();
    let mut buf = [0u8; 512];
    client
        .recv_from(&mut buf)
        .expect("end_round ran before the response was sent");
    got_response.send(()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while handler.first_round.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*handler.first_round.lock().unwrap(), Some(true));
    server.shutdown();
}

#[test]
fn udp_roundtrip() {
    let server = Server::bind(local(0), EchoA::new(), test_cfg()).unwrap();
    let addr = server.udp_addr().unwrap();

    let client = onetdns_core::udp::bind(local(0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .send_to(&query_bytes(0x4242, "a.example.com"), addr)
        .unwrap();

    let mut buf = [0u8; 4096];
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp = Message::parse(&buf[..n]).unwrap();

    assert_eq!(resp.header.id, 0x4242);
    assert!(resp.header.response);
    assert_eq!(resp.questions.len(), 1);
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 2, 3, 4)),
        other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
    server.shutdown();
}

#[test]
/// Answering would make this server a reflection platform.
fn udp_silently_drops_unsolicited_dns_responses() {
    let mut cfg = test_cfg();
    cfg.tcp = false;
    let handler = EchoA::new();
    let server = Server::bind(local(0), handler.clone(), cfg).unwrap();
    let addr = server.udp_addr().unwrap();

    let client = onetdns_core::udp::bind(local(0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let mut unsolicited = Message::query(
        0x5151,
        Name::from_str("loop.example").unwrap(),
        RecordType::A,
    );
    unsolicited.header.response = true;
    client
        .send_to(&unsolicited.try_encode().unwrap(), addr)
        .unwrap();

    let error = client.recv_from(&mut [0u8; 512]).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    assert!(handler.threads.lock().unwrap().is_empty());
    server.shutdown();
}

struct PanicOnFirstRequest {
    calls: std::sync::atomic::AtomicUsize,
}

impl Handler for PanicOnFirstRequest {
    fn handle(&self, request: &Message, ctx: &RequestCtx) -> Option<Message> {
        if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
            panic!("simulated malicious request");
        }
        EchoA::new().handle(request, ctx)
    }
}

#[test]
fn udp_worker_survives_panicking_request_and_serves_next_client() {
    let mut cfg = test_cfg();
    cfg.udp_workers = 1;
    cfg.tcp = false;
    let handler = Arc::new(PanicOnFirstRequest {
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let server = Server::bind(local(0), handler.clone(), cfg).unwrap();
    let address = server.udp_addr().unwrap();
    let faulting_client = onetdns_core::udp::bind(local(0)).unwrap();
    faulting_client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let healthy_client = onetdns_core::udp::bind(local(0)).unwrap();
    healthy_client
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();

    faulting_client
        .send_to(&query_bytes(1, "panic.example"), address)
        .unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while handler.calls.load(Ordering::Acquire) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "패닉 요청이 처리되지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(handler.calls.load(Ordering::Acquire), 1);
    let started = std::time::Instant::now();
    healthy_client
        .send_to(&query_bytes(2, "healthy.example"), address)
        .unwrap();
    let mut wire = [0u8; 512];
    let (length, _) = healthy_client.recv_from(&mut wire).unwrap();
    let response = Message::parse(&wire[..length]).unwrap();
    assert_eq!(response.header.id, 2);
    assert_eq!(response.answers.len(), 1);
    assert!(started.elapsed() < Duration::from_millis(250));

    let error = faulting_client.recv_from(&mut [0u8; 512]).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    server.shutdown();
}

#[cfg(unix)]
struct SwitchingReactor {
    active: std::sync::atomic::AtomicBool,
    asked: AtomicUsize,
    submitted: AtomicUsize,
    handled: AtomicUsize,
}

#[cfg(unix)]
impl Handler for SwitchingReactor {
    fn handle(&self, request: &Message, _ctx: &RequestCtx) -> Option<Message> {
        self.handled.fetch_add(1, Ordering::SeqCst);
        let mut resp = Message::default();
        resp.header.id = request.header.id;
        resp.header.response = true;
        resp.questions = request.questions.clone();
        Some(resp)
    }

    fn reactor_active(&self) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.active.load(Ordering::SeqCst)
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
    ) -> ReactorDisposition {
        self.submitted.fetch_add(1, Ordering::SeqCst);
        out.clear();
        out.push_bytes(packet);
        out.buf[2] |= 0x80;
        ReactorDisposition::Respond
    }
}

#[cfg(unix)]
#[test]
/// Reactor use changes when the config is replaced: reading it once at thread start would keep
/// queries away from a reactor turned on later. A reactor loop that left the socket
/// non-blocking would make the synchronous loop's receives spin.
fn udp_worker_follows_the_reactor_switch_at_runtime() {
    let handler = Arc::new(SwitchingReactor {
        active: std::sync::atomic::AtomicBool::new(false),
        asked: AtomicUsize::new(0),
        submitted: AtomicUsize::new(0),
        handled: AtomicUsize::new(0),
    });
    let mut cfg = test_cfg();
    cfg.tcp = false;
    cfg.udp_reactor = true;
    let server = Server::bind(local(0), handler.clone(), cfg).unwrap();
    let addr = server.udp_addr().unwrap();
    let client = onetdns_core::udp::bind(local(0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    // A worker that switched loops takes effect from the next query, so keep sending until the
    // condition holds.
    let query_until = |failure: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut id = 0u16;
        while !done() {
            assert!(Instant::now() < deadline, "{failure}");
            id = id.wrapping_add(1);
            client
                .send_to(&query_bytes(id, "switch.example"), addr)
                .unwrap();
            let _ = client.recv_from(&mut [0u8; 512]);
        }
    };

    query_until(
        "리액터를 끈 채로 띄운 워커가 동기 경로로 답하지 않았습니다",
        &|| handler.handled.load(Ordering::SeqCst) > 0,
    );
    assert_eq!(
        handler.submitted.load(Ordering::SeqCst),
        0,
        "리액터가 꺼져 있는데 질의를 리액터에 넘겼습니다"
    );

    handler.active.store(true, Ordering::SeqCst);
    query_until(
        "리액터를 켠 뒤에도 질의가 리액터로 가지 않았습니다",
        &|| handler.submitted.load(Ordering::SeqCst) > 0,
    );

    handler.active.store(false, Ordering::SeqCst);
    let handled = handler.handled.load(Ordering::SeqCst);
    query_until(
        "리액터를 끈 뒤에도 동기 경로로 돌아오지 않았습니다",
        &|| handler.handled.load(Ordering::SeqCst) > handled,
    );

    // The receive timeout is 100 ms, so a pause asks only a few times; spinning would ask tens
    // of thousands of times.
    let asked = handler.asked.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(500));
    let idle = handler.asked.load(Ordering::SeqCst) - asked;
    assert!(
        idle < 50,
        "쉬는 동안 리액터 사용 여부를 {idle}번 물었습니다. 수신이 기다리지 않고 헛돕니다"
    );
    server.shutdown();
}

#[test]
fn tcp_roundtrip() {
    let server = Server::bind(local(0), EchoA::new(), test_cfg()).unwrap();
    let addr = server.tcp_addr().unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let q = query_bytes(0x0007, "b.example.com");
    stream.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
    stream.write_all(&q).unwrap();

    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).unwrap();
    let len = u16::from_be_bytes(lenb) as usize;
    let mut rb = vec![0u8; len];
    stream.read_exact(&mut rb).unwrap();
    let resp = Message::parse(&rb).unwrap();

    assert_eq!(resp.header.id, 0x0007);
    assert_eq!(resp.answers.len(), 1);

    let q2 = query_bytes(0x0008, "c.example.com");
    stream.write_all(&(q2.len() as u16).to_be_bytes()).unwrap();
    stream.write_all(&q2).unwrap();
    stream.read_exact(&mut lenb).unwrap();
    let len = u16::from_be_bytes(lenb) as usize;
    let mut rb2 = vec![0u8; len];
    stream.read_exact(&mut rb2).unwrap();
    assert_eq!(Message::parse(&rb2).unwrap().header.id, 0x0008);

    drop(stream);
    server.shutdown();
}

#[test]
fn tcp_wire_response_bypasses_message_parser_and_handler() {
    let mut cfg = test_cfg();
    cfg.udp = false;
    let handler = Arc::new(TcpWireOnly {
        slow_calls: AtomicUsize::new(0),
    });
    let server = Server::bind(local(0), handler.clone(), cfg).unwrap();
    let mut stream = TcpStream::connect(server.tcp_addr().unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let query = query_bytes(0x2929, "wire.example");
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&query).unwrap();

    let mut length = [0u8; 2];
    stream.read_exact(&mut length).unwrap();
    let mut wire = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut wire).unwrap();
    let response = Message::parse(&wire).unwrap();
    assert!(response.header.response);
    assert_eq!(response.header.id, 0x2929);
    assert_eq!(handler.slow_calls.load(Ordering::Relaxed), 0);
    server.shutdown();
}

#[test]
fn tcp_closes_on_unsolicited_dns_response_without_calling_handler() {
    let mut cfg = test_cfg();
    cfg.udp = false;
    let handler = EchoA::new();
    let server = Server::bind(local(0), handler.clone(), cfg).unwrap();

    let mut stream = TcpStream::connect(server.tcp_addr().unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut unsolicited = Message::query(
        0x6161,
        Name::from_str("loop.example").unwrap(),
        RecordType::A,
    );
    unsolicited.header.response = true;
    let wire = unsolicited.try_encode().unwrap();
    stream
        .write_all(&(wire.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&wire).unwrap();

    assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
    assert!(handler.threads.lock().unwrap().is_empty());
    server.shutdown();
}

#[test]
fn every_open_connection_is_answered_while_the_others_stay_open() {
    let mut cfg = test_cfg();
    cfg.udp = false;
    cfg.tcp_acceptors = 1;
    let server = Server::bind(local(0), EchoA::new(), cfg).unwrap();
    let address = server.tcp_addr().unwrap();

    let mut clients: Vec<_> = (0..64u16)
        .map(|id| {
            let mut client = TcpStream::connect(address).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let query = query_bytes(id, "open.example");
            client
                .write_all(&(query.len() as u16).to_be_bytes())
                .unwrap();
            client.write_all(&query).unwrap();
            (id, client)
        })
        .collect();
    for (id, client) in &mut clients {
        let mut length = [0u8; 2];
        client.read_exact(&mut length).unwrap();
        let mut wire = vec![0; u16::from_be_bytes(length) as usize];
        client.read_exact(&mut wire).unwrap();
        assert_eq!(Message::parse(&wire).unwrap().header.id, *id);
    }

    drop(clients);
    server.shutdown();
}

struct LargeResponder;
impl Handler for LargeResponder {
    fn handle(&self, request: &Message, _ctx: &RequestCtx) -> Option<Message> {
        let q = request.questions.first()?;
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.questions = request.questions.clone();
        for octet in 1..=64 {
            response.answers.push(Record::new(
                q.name.clone(),
                300,
                RData::A(Ipv4Addr::new(198, 51, 100, octet)),
            ));
        }
        Some(response)
    }
}

#[test]
fn udp_truncation_retries_over_tcp_with_complete_answer() {
    let server = Server::bind(local(0), Arc::new(LargeResponder), test_cfg()).unwrap();
    let query = query_bytes(0x5151, "large.example.com");

    let udp = onetdns_core::udp::bind(local(0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    udp.send_to(&query, server.udp_addr().unwrap()).unwrap();
    let mut udp_buf = [0u8; 512];
    let (udp_len, _) = udp.recv_from(&mut udp_buf).unwrap();
    let truncated = Message::parse(&udp_buf[..udp_len]).unwrap();
    assert!(truncated.header.truncated);
    assert!(udp_len <= 512);

    let mut tcp = TcpStream::connect(server.tcp_addr().unwrap()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
    tcp.write_all(&query).unwrap();
    let mut len = [0u8; 2];
    tcp.read_exact(&mut len).unwrap();
    let mut wire = vec![0; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut wire).unwrap();
    let complete = Message::parse(&wire).unwrap();
    assert!(!complete.header.truncated);
    assert_eq!(complete.answers.len(), 64);
    server.shutdown();
}

struct TripleResponder;
impl Handler for TripleResponder {
    fn handle(&self, request: &Message, _ctx: &RequestCtx) -> Option<Message> {
        let mut m = Message::default();
        m.header.id = request.header.id;
        m.header.response = true;
        Some(m)
    }
    fn handle_multi(&self, request: &Message, _ctx: &RequestCtx) -> Option<Vec<Message>> {
        let q = request.questions.first()?;
        let out = (0..3u32)
            .map(|i| {
                let mut m = Message::default();
                m.header.id = request.header.id;
                m.header.response = true;
                m.answers.push(Record::new(
                    q.name.clone(),
                    i,
                    RData::A(Ipv4Addr::new(10, 0, 0, i as u8)),
                ));
                m
            })
            .collect();
        Some(out)
    }
}

#[test]
fn tcp_multi_message_response() {
    let server = Server::bind(local(0), Arc::new(TripleResponder), test_cfg()).unwrap();
    let addr = server.tcp_addr().unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let q = query_bytes(0x00AA, "xfer.example.com");
    stream.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
    stream.write_all(&q).unwrap();

    for expect_ttl in 0..3u32 {
        let mut lenb = [0u8; 2];
        stream.read_exact(&mut lenb).unwrap();
        let len = u16::from_be_bytes(lenb) as usize;
        let mut rb = vec![0u8; len];
        stream.read_exact(&mut rb).unwrap();
        let resp = Message::parse(&rb).unwrap();
        assert_eq!(resp.header.id, 0x00AA);
        assert_eq!(resp.answers[0].ttl, expect_ttl, "envelope 순서 보존");
    }
    drop(stream);
    server.shutdown();
}

#[test]
fn concurrent_load() {
    let handler = EchoA::new();
    let server = Server::bind(local(0), handler.clone(), test_cfg()).unwrap();
    let addr = server.udp_addr().unwrap();

    let mut joins = vec![];
    for t in 0..8u16 {
        joins.push(std::thread::spawn(move || {
            let client = onetdns_core::udp::bind(local(0)).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut ok = 0;
            for i in 0..8u16 {
                let id = t * 100 + i;
                client
                    .send_to(&query_bytes(id, "load.example.com"), addr)
                    .unwrap();
                let mut buf = [0u8; 4096];
                if let Ok((n, _)) = client.recv_from(&mut buf) {
                    if let Ok(m) = Message::parse(&buf[..n]) {
                        if m.header.id == id && m.answers.len() == 1 {
                            ok += 1;
                        }
                    }
                }
            }
            ok
        }));
    }
    let total: u32 = joins.into_iter().map(|j| j.join().unwrap()).sum();
    assert_eq!(total, 64, "동시 64질의 전부 응답");

    let used = handler.threads.lock().unwrap().len();
    assert!(used >= 1);
    server.shutdown();
}

#[test]
/// A port left bound would prevent restarting.
fn drop_stops_workers_and_releases_listener_ports() {
    let mut udp_cfg = test_cfg();
    udp_cfg.tcp = false;
    let udp_server = Server::bind(local(0), EchoA::new(), udp_cfg).unwrap();
    let udp_addr = udp_server.udp_addr().unwrap();
    drop(udp_server);
    let rebound_udp = onetdns_core::udp::bind(udp_addr).expect("UDP port released on drop");
    drop(rebound_udp);

    let mut tcp_cfg = test_cfg();
    tcp_cfg.udp = false;
    let tcp_server = Server::bind(local(0), EchoA::new(), tcp_cfg).unwrap();
    let tcp_addr = tcp_server.tcp_addr().unwrap();
    drop(tcp_server);
    let rebound_tcp = std::net::TcpListener::bind(tcp_addr).expect("TCP port released on drop");
    drop(rebound_tcp);
}

fn ask(stream: &mut TcpStream, id: u16) -> Option<u16> {
    let q = query_bytes(id, "drain.example.com");
    stream.write_all(&(q.len() as u16).to_be_bytes()).ok()?;
    stream.write_all(&q).ok()?;
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).ok()?;
    let mut rb = vec![0u8; u16::from_be_bytes(lenb) as usize];
    stream.read_exact(&mut rb).ok()?;
    Some(Message::parse(&rb).ok()?.header.id)
}

#[test]
/// A stop rings the acceptor's bell, so it does not wait out the acceptor's poll interval.
fn stopping_wakes_an_idle_acceptor_at_once() {
    let poll = Duration::from_secs(1);
    let mut cfg = test_cfg();
    cfg.udp = false;
    cfg.poll_interval = poll;
    let mut server = Server::bind(local(0), EchoA::new(), cfg).unwrap();
    let mut stream = TcpStream::connect(server.tcp_addr().unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // Answered, so the acceptor has gone back to waiting.
    assert_eq!(ask(&mut stream, 1), Some(1));

    let started = Instant::now();
    server.stop_reading();
    let stopped = started.elapsed();
    assert!(
        stopped < poll / 2,
        "멈추라는 신호를 받은 accept 스레드는 확인 주기를 기다리지 않고 끝나야 합니다: {stopped:?}"
    );
}

#[test]
/// A connection accepted before the stop is still answered, and closes once it goes idle.
fn stopping_answers_open_connections_then_closes_them_when_idle() {
    let mut cfg = test_cfg();
    cfg.udp = false;
    let server = Server::bind(local(0), EchoA::new(), cfg).unwrap();
    let mut stream = TcpStream::connect(server.tcp_addr().unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(ask(&mut stream, 1), Some(1));

    let stopping = std::thread::spawn(move || {
        let started = Instant::now();
        server.shutdown();
        started.elapsed()
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        ask(&mut stream, 2),
        Some(2),
        "멈추는 중에 받은 질의에 답하지 않았습니다"
    );
    assert_eq!(
        stream.read(&mut [0u8; 1]).ok(),
        Some(0),
        "조용해진 연결을 닫지 않았습니다"
    );
    assert!(stopping.join().unwrap() < onetdns_core::tcp::DRAIN_LIMIT);
}

#[test]
/// Windows UDP workers wait without a timeout and must be woken over loopback at shutdown; a
/// wrong wake-up address would never finish the join.
fn unspecified_udp_listener_with_many_workers_stops() {
    let mut cfg = test_cfg();
    cfg.tcp = false;
    cfg.udp_workers = 32;
    let server = Server::bind(
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        EchoA::new(),
        cfg,
    )
    .unwrap();
    let addr = server.udp_addr().unwrap();
    let started = std::time::Instant::now();
    drop(server);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    drop(onetdns_core::udp::bind(addr).expect("UDP port released on drop"));
}

#[test]
fn a_signal_alone_ends_the_udp_workers() {
    let mut cfg = test_cfg();
    cfg.tcp = false;
    cfg.udp_workers = 4;
    let mut server = Server::bind(local(0), EchoA::new(), cfg).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let wait = |done: &dyn Fn() -> bool, failure: &str| {
        while !done() {
            assert!(Instant::now() < deadline, "{failure}");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    wait(
        &|| udp_readers(&server.workers.queues) == 4,
        "UDP 워커가 모두 읽기 시작하지 않았습니다",
    );
    let client = onetdns_core::udp::bind(local(0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .send_to(
            &query_bytes(1, "wake.example.com"),
            server.udp_addr().unwrap(),
        )
        .unwrap();
    client
        .recv_from(&mut [0u8; 512])
        .expect("답하지 않았습니다");

    server.signal_stop();
    wait(
        &|| server.workers.udp.iter().all(JoinHandle::is_finished),
        "멈추라는 신호만으로는 UDP 워커가 끝나지 않았습니다",
    );
}

#[test]
fn worker_count_logic() {
    assert_eq!(sys::worker_count(4), 4);
    assert_eq!(
        sys::worker_count(1024),
        1024,
        "설정한 수는 그대로 써야 합니다"
    );
    assert_eq!(
        sys::worker_count(0),
        std::thread::available_parallelism().map_or(1, |n| n.get())
    );
}

#[test]
fn poll_interval_is_bounded_for_public_runtime_callers() {
    assert_eq!(sys::poll_interval(Duration::ZERO), Duration::from_millis(1));
    assert_eq!(
        sys::poll_interval(Duration::from_millis(100)),
        Duration::from_millis(100)
    );
    assert_eq!(
        sys::poll_interval(Duration::from_secs(60)),
        Duration::from_secs(1)
    );
}

#[test]
fn only_multi_message_stream_transports_advertise_zone_transfer() {
    assert!(Transport::Do53Tcp.supports_xfr());
    assert!(Transport::DoT.supports_xfr());
    assert!(!Transport::DoQ.supports_xfr());
    assert!(!Transport::DoH.supports_xfr());
    assert!(!Transport::DoH3.supports_xfr());
}
