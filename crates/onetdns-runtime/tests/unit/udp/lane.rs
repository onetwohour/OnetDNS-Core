use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Mutex, OnceLock};

use onetdns_proto::Message;

use super::*;
use crate::testing::{config, echo, loopback_client, query_wire, server, LOOPBACK};
use crate::udp::{fallbacks, fallbacks_dropped};
use crate::{RequestCtx, Transmit};

/// How often a busy lane asks to be driven.
const TICK: Duration = Duration::from_millis(10);

const SIDE: u32 = 7;

#[derive(Clone, Copy, PartialEq)]
enum Finish {
    Never,
    Answer,
    GiveBack,
}

/// Queries by ID, with when each was received.
type Seen = Mutex<Vec<(u16, Instant)>>;

/// Answers `hit.example` at once, panics on `panic.example`, and has its lane do with the rest what
/// the test tells it to.
struct Script {
    active: AtomicBool,
    /// Queries it takes at once.
    room: AtomicUsize,
    crash: AtomicBool,
    finish: Mutex<Finish>,
    /// Lanes watch it, and answer what they hold once it is written to.
    side: Option<UdpSocket>,
    opened: AtomicUsize,
    closed: AtomicUsize,
    rounds: AtomicUsize,
    /// Events that belong to no socket of the lane.
    strays: AtomicUsize,
    full: Seen,
    taken: Seen,
    /// What the synchronous path resolved.
    resolved: Seen,
}

impl Script {
    fn new(finish: Finish) -> Self {
        Self {
            active: AtomicBool::new(true),
            room: AtomicUsize::new(usize::MAX),
            crash: AtomicBool::new(false),
            finish: Mutex::new(finish),
            side: None,
            opened: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
            rounds: AtomicUsize::new(0),
            strays: AtomicUsize::new(0),
            full: Seen::default(),
            taken: Seen::default(),
            resolved: Seen::default(),
        }
    }

    fn finish(&self, finish: Finish) {
        *self.finish.lock().unwrap() = finish;
    }

    fn rounds(&self) -> usize {
        self.rounds.load(Ordering::SeqCst)
    }
}

fn seen(queries: &Seen) -> Vec<(u16, Instant)> {
    queries.lock().unwrap().clone()
}

fn wait_until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn id(packet: &[u8]) -> u16 {
    u16::from_be_bytes([packet[0], packet[1]])
}

fn asks(packet: &[u8], label: &[u8]) -> bool {
    packet.windows(label.len()).any(|window| window == label)
}

fn answered(client: &UdpSocket) -> Option<u16> {
    let mut wire = [0u8; 512];
    let (len, _) = client.recv_from(&mut wire).ok()?;
    let message = Message::parse(&wire[..len]).ok()?;
    message.header.response.then_some(message.header.id)
}

impl Handler for Script {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn respond(
        &self,
        request: &Message,
        _ctx: &RequestCtx<'_>,
        received: Instant,
        out: &mut dyn Transmit,
    ) -> bool {
        let query = (request.header.id, received);
        self.resolved.lock().unwrap().push(query);
        let mut response = request.clone();
        response.header.response = true;
        out.send(&response).is_some()
    }

    fn reactor_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    fn lane<'a>(&'a self, poller: &'a Poller) -> Box<dyn Lane + 'a> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        if let Some(side) = &self.side {
            poller.add(side, Interest::Read, SIDE).unwrap();
        }
        Box::new(Taken {
            script: self,
            queries: Vec::new(),
            driven: Instant::now(),
        })
    }
}

struct Taken<'a> {
    script: &'a Script,
    queries: Vec<(SocketAddr, Box<[u8]>, Instant)>,
    driven: Instant,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        self.script.closed.fetch_add(1, Ordering::SeqCst);
    }
}

impl Lane for Taken<'_> {
    fn submit(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        received: Instant,
        _now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        assert!(!asks(packet, b"\x05panic"), "crafted query");
        if asks(packet, b"\x03hit") {
            return echo(packet, out);
        }
        if !self.script.reactor_active() {
            return LaneDisposition::Fallback;
        }
        let query = (id(packet), received);
        if !self.has_room() {
            self.script.full.lock().unwrap().push(query);
            return LaneDisposition::Full;
        }
        self.script.taken.lock().unwrap().push(query);
        self.queries.push((ctx.src, packet.into(), received));
        LaneDisposition::Submitted
    }

    fn has_room(&mut self) -> bool {
        self.queries.len() < self.script.room.load(Ordering::SeqCst)
    }

    fn busy(&self) -> bool {
        !self.queries.is_empty()
    }

    fn next_wake(&self) -> Option<Instant> {
        (self.busy() && self.script.side.is_none()).then(|| self.driven + TICK)
    }

    fn advance(&mut self, ready: &[Ready], now: Instant, sink: &mut dyn LaneSink) {
        self.script.rounds.fetch_add(1, Ordering::SeqCst);
        self.driven = now;
        assert!(
            !self.script.crash.swap(false, Ordering::SeqCst),
            "crafted reply"
        );
        for event in ready {
            match &self.script.side {
                Some(side) if event.tag == SIDE => {
                    side.recv_from(&mut [0u8; 1]).unwrap();
                    self.script.finish(Finish::Answer);
                }
                _ => {
                    self.script.strays.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        match *self.script.finish.lock().unwrap() {
            Finish::Never => {}
            Finish::Answer => {
                for (client, mut packet, _) in self.queries.drain(..) {
                    packet[2] |= 0x80;
                    sink.answer(client, &packet);
                }
            }
            Finish::GiveBack => {
                for (client, packet, received) in self.queries.drain(..) {
                    sink.hold(client, packet, received);
                }
            }
        }
    }
}

/// Runs `test` with a lane of `script` that only the test drives, on a socket of its own.
fn driven(
    script: &Arc<Script>,
    drain_until: Instant,
    test: impl FnOnce(&mut Driver<'_, Script>, &UdpSocket),
) {
    let sock = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let mut post = Post::new(&sock, Duration::from_millis(100)).unwrap();
    let drain_until = Arc::new(OnceLock::from(drain_until));
    let fallbacks = fallbacks(sock, 1, script.clone(), &drain_until).unwrap();
    let reader = Reader {
        handler: script.as_ref(),
        shutdown: &AtomicBool::new(true),
        fallbacks: &fallbacks,
        batch_size: 4,
    };
    let sock = fallbacks.work().socket();
    let sock = sock.as_ref().unwrap();
    test(&mut Driver::new(&reader, &mut post), sock);
    assert_eq!(fallbacks.close(None), 0);
}

#[test]
fn one_worker_per_socket_drives_a_lane() {
    let script = Arc::new(Script::new(Finish::Answer));
    let (server, client, addr) = server(script.clone(), 3, true);
    for id in 0..20 {
        client
            .send_to(&query_wire(id, "miss.example"), addr)
            .unwrap();
        assert_eq!(answered(&client), Some(id));
    }
    server.shutdown();
    assert_eq!(
        script.opened.load(Ordering::SeqCst),
        1,
        "소켓 하나에 레인이 여럿 붙었습니다"
    );
}

#[test]
fn every_handed_over_socket_is_read() {
    let script = Arc::new(Script::new(Finish::Answer));
    let udp: Vec<UdpSocket> = (0..2)
        .map(|_| onetdns_core::udp::bind(LOOPBACK).unwrap())
        .collect();
    let addrs: Vec<_> = udp.iter().map(|sock| sock.local_addr().unwrap()).collect();
    let sockets = crate::ServerSockets {
        udp,
        ..Default::default()
    };
    let server = crate::Server::serve(sockets, script.clone(), config(1, true)).unwrap();
    let client = loopback_client();
    for (id, addr) in (0u16..).zip(&addrs) {
        client
            .send_to(&query_wire(id, "miss.example"), addr)
            .unwrap();
        assert_eq!(
            answered(&client),
            Some(id),
            "넘겨받은 소켓 가운데 읽지 않는 것이 있습니다"
        );
    }
    server.shutdown();
    assert_eq!(script.opened.load(Ordering::SeqCst), 2);
}

#[test]
fn a_ready_socket_and_room_for_a_waiting_query_end_the_wait() {
    let side = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let target = side.local_addr().unwrap();
    let script = Arc::new(Script {
        side: Some(side),
        room: AtomicUsize::new(1),
        ..Script::new(Finish::Never)
    });
    let config = crate::ServerConfig {
        poll_interval: Duration::from_secs(1),
        ..config(1, true)
    };
    let server = crate::Server::bind(LOOPBACK, script.clone(), config).unwrap();
    let client = loopback_client();
    let addr = server.udp_addr().unwrap();
    for (id, seen_by) in [(3, &script.taken), (4, &script.full)] {
        client
            .send_to(&query_wire(id, "miss.example"), addr)
            .unwrap();
        wait_until("레인이 질의를 받지 않았습니다", || {
            !seen(seen_by).is_empty()
        });
    }
    std::thread::sleep(Duration::from_millis(50));

    let written = Instant::now();
    client.send_to(&[0], target).unwrap();
    for (id, ready) in [(3, "레인의 소켓이 준비됐는데"), (4, "자리가 났는데")] {
        assert_eq!(answered(&client), Some(id));
        let took = written.elapsed();
        assert!(
            took < Duration::from_millis(500),
            "{ready} {took:?} 뒤에야 답했습니다"
        );
    }
    server.shutdown();
    assert_eq!(
        script.strays.load(Ordering::SeqCst),
        0,
        "수신 소켓의 이벤트가 레인에 넘어갔습니다"
    );
}

#[test]
fn a_panic_in_the_lane_spares_the_socket() {
    let script = Arc::new(Script::new(Finish::Answer));
    script.crash.store(true, Ordering::SeqCst);
    let (server, client, addr) = server(script.clone(), 1, true);
    client
        .send_to(&query_wire(1, "panic.example"), addr)
        .unwrap();
    wait_until("레인을 돌리지 않았습니다", || {
        !script.crash.load(Ordering::SeqCst)
    });
    client
        .send_to(&query_wire(2, "miss.example"), addr)
        .unwrap();
    let answer = answered(&client);
    server.shutdown();
    assert_eq!(answer, Some(2), "패닉 뒤에 소켓이 답하지 않았습니다");
}

#[test]
fn a_full_lane_answers_the_rest_and_then_takes_the_newest_first() {
    let script = Arc::new(Script::new(Finish::Answer));
    script.room.store(0, Ordering::SeqCst);
    let (server, client, addr) = server(script.clone(), 1, true);
    for id in 1..=3 {
        client
            .send_to(&query_wire(id, "miss.example"), addr)
            .unwrap();
        wait_until("자리가 없는 질의를 읽지 않았습니다", || {
            seen(&script.full).len() == usize::from(id)
        });
    }
    client.send_to(&query_wire(4, "hit.example"), addr).unwrap();
    assert_eq!(
        answered(&client),
        Some(4),
        "레인이 가득 찬 동안 바로 답할 수 있는 질의가 기다렸습니다"
    );
    let rounds = script.rounds();
    std::thread::sleep(Duration::from_millis(500));
    let rounds = script.rounds() - rounds;
    assert!(rounds < 50, "자리를 기다리는 동안 {rounds}번 헛돌았습니다");

    script.room.store(usize::MAX, Ordering::SeqCst);
    let answers: Vec<_> = (0..3).map(|_| answered(&client)).collect();
    server.shutdown();
    assert_eq!(answers, [Some(3), Some(2), Some(1)]);
    let mut full = seen(&script.full);
    full.reverse();
    assert_eq!(
        seen(&script.taken),
        full,
        "기다린 질의의 받은 시각이 바뀌었습니다"
    );
}

#[test]
fn a_full_queue_drops_its_oldest() {
    let script = Arc::new(Script::new(Finish::Never));
    script.room.store(0, Ordering::SeqCst);
    driven(&script, Instant::now(), |driver, _| {
        let packet = query_wire(0, "miss.example");
        let client = LOOPBACK;
        let intake = &mut driver.intake;
        intake.capacity = 2 * Held::bytes(packet.len());
        let dropped = fallbacks_dropped();
        let mut writer = Writer::with_limit(SERVER_UDP_MAX);
        for id in 1..=3 {
            let packet = query_wire(id, "miss.example");
            let now = Now::read();
            assert!(!intake.submit(&packet, client, now.instant, now, &mut writer));
        }
        assert!(fallbacks_dropped() > dropped, "넘친 질의를 세지 않았습니다");
        assert!(intake.next().is_none(), "자리가 없는데 질의를 꺼냈습니다");
        script.room.store(usize::MAX, Ordering::SeqCst);
        let kept: Vec<_> = std::iter::from_fn(|| intake.next()).collect();
        let kept: Vec<_> = kept.iter().map(|query| id(&query.packet)).collect();
        assert_eq!(kept, [3, 2]);
        assert_eq!(intake.bytes, 0, "꺼낸 질의의 크기를 빼지 않았습니다");
    });
}

#[test]
fn a_query_the_lane_gives_back_is_resolved_by_a_spare() {
    let script = Arc::new(Script::new(Finish::GiveBack));
    let (server, client, addr) = server(script.clone(), 1, true);
    client
        .send_to(&query_wire(7, "miss.example"), addr)
        .unwrap();
    let answer = answered(&client);
    server.shutdown();
    assert_eq!(answer, Some(7), "레인이 돌려준 질의에 답하지 않았습니다");
    assert_eq!(
        seen(&script.resolved),
        seen(&script.taken),
        "예비 워커가 푼 질의의 받은 시각이 바뀌었습니다"
    );
}

#[test]
fn a_lane_finishes_what_it_took_once_the_reactor_is_off() {
    let script = Arc::new(Script::new(Finish::Never));
    let (server, client, addr) = server(script.clone(), 1, true);
    client
        .send_to(&query_wire(1, "miss.example"), addr)
        .unwrap();
    wait_until("레인이 질의를 받지 않았습니다", || {
        !seen(&script.taken).is_empty()
    });
    script.active.store(false, Ordering::SeqCst);
    client
        .send_to(&query_wire(2, "miss.example"), addr)
        .unwrap();
    assert_eq!(
        answered(&client),
        Some(2),
        "리액터를 끈 뒤에 온 질의를 동기 경로가 풀지 않았습니다"
    );
    script.finish(Finish::Answer);
    assert_eq!(
        answered(&client),
        Some(1),
        "리액터를 끄기 전에 받은 질의를 버렸습니다"
    );
    wait_until("할 일이 끝난 레인을 닫지 않았습니다", || {
        script.closed.load(Ordering::SeqCst) == 1
    });
    client
        .send_to(&query_wire(3, "miss.example"), addr)
        .unwrap();
    assert_eq!(answered(&client), Some(3));
    server.shutdown();
    assert_eq!(seen(&script.taken).len(), 1);
}

#[test]
fn every_worker_reads_again_once_the_reactor_is_off() {
    let script = Arc::new(Script::new(Finish::Answer));
    let (server, _, _) = server(script.clone(), 3, true);
    let readers = || server.workers.queues[0].work().readers();
    wait_until(
        "레인을 모는 워커만 소켓을 읽어야 합니다",
        || script.opened.load(Ordering::SeqCst) == 1 && readers() == 1,
    );
    // Long enough for the others to go to sleep.
    std::thread::sleep(Duration::from_millis(50));
    script.active.store(false, Ordering::SeqCst);
    wait_until(
        "리액터를 껐는데 소켓을 읽지 않는 워커가 있습니다",
        || readers() == 3,
    );
    server.shutdown();
}

#[test]
fn a_stop_waits_for_the_lane_and_no_longer() {
    let script = Arc::new(Script::new(Finish::Never));
    let (mut server, client, addr) = server(script.clone(), 1, true);
    client
        .send_to(&query_wire(1, "miss.example"), addr)
        .unwrap();
    wait_until("레인이 질의를 받지 않았습니다", || {
        !seen(&script.taken).is_empty()
    });
    let stopped = Instant::now();
    server.signal_stop();
    std::thread::sleep(Duration::from_millis(100));
    script.finish(Finish::Answer);
    server.shutdown();
    let took = stopped.elapsed();
    assert_eq!(
        answered(&client),
        Some(1),
        "멈추기 전에 레인이 받은 질의에 답하지 않았습니다"
    );
    assert!(
        took < DRAIN_LIMIT,
        "레인이 할 일을 끝냈는데 {took:?} 동안 기다렸습니다"
    );
}

#[test]
fn a_draining_lane_leaves_new_datagrams_unread() {
    let script = Arc::new(Script::new(Finish::Never));
    let drain = Duration::from_millis(300);
    driven(&script, Instant::now() + drain, |driver, sock| {
        let client = loopback_client();
        let now = Now::read();
        let mut writer = Writer::with_limit(SERVER_UDP_MAX);
        let taken = query_wire(1, "miss.example");
        let submitted = driver
            .intake
            .submit(&taken, LOOPBACK, now.instant, now, &mut writer);
        assert!(!submitted && driver.intake.busy());
        client
            .send_to(&query_wire(2, "miss.example"), sock.local_addr().unwrap())
            .unwrap();

        driver.drain(sock);
        let rounds = script.rounds();
        assert!(
            (2..100).contains(&rounds),
            "비우는 동안 레인을 {rounds}번 돌렸습니다"
        );
        let mut left = [0u8; 512];
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.recv_from(&mut left)
            .expect("비우는 동안 온 질의를 읽어 버렸습니다");
        assert_eq!(id(&left), 2);
    });
}
