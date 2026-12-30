use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::OnceLock;

use onetdns_proto::Message;

use super::*;
use crate::testing::{
    config, echo, id, loopback_client, query_wire, response_to, seen, server, wait_until, Finish,
    Script, LOOPBACK,
};
use crate::udp::{fallbacks, fallbacks_dropped};
use crate::{UdpConfig, UdpServer};

fn answered(client: &UdpSocket) -> Option<u16> {
    let mut wire = [0u8; 512];
    let (len, _) = client.recv_from(&mut wire).ok()?;
    let message = Message::parse(&wire[..len]).ok()?;
    message.header.response.then_some(message.header.id)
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
    drop(server);
    assert_eq!(
        script.opened.load(Ordering::SeqCst),
        1,
        "소켓 하나에 레인이 여럿 붙었습니다"
    );
}

#[test]
fn every_handed_over_socket_is_read() {
    let script = Arc::new(Script::new(Finish::Answer));
    let sockets: Vec<UdpSocket> = (0..2)
        .map(|_| onetdns_core::udp::bind(LOOPBACK).unwrap())
        .collect();
    let addrs: Vec<_> = sockets
        .iter()
        .map(|sock| sock.local_addr().unwrap())
        .collect();
    let server = UdpServer::serve(sockets, &script, &config(1, true)).unwrap();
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
    drop(server);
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
    let config = UdpConfig {
        poll_interval: Duration::from_secs(1),
        ..config(1, true)
    };
    let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let server = UdpServer::serve(vec![socket], &script, &config).unwrap();
    let client = loopback_client();
    let addr = server.addr();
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
    drop(server);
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
    drop(server);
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
    drop(server);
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
    drop(server);
    assert_eq!(answer, Some(7), "레인이 돌려준 질의에 답하지 않았습니다");
    assert_eq!(
        seen(&script.resolved),
        seen(&script.taken),
        "예비 워커가 푼 질의의 받은 시각이 바뀌었습니다"
    );
}

#[test]
fn a_query_the_lane_drops_gets_no_datagram() {
    let script = Arc::new(Script::new(Finish::Drop));
    let (_server, client, addr) = server(script.clone(), 1, true);
    let ask = |id, name| client.send_to(&query_wire(id, name), addr).unwrap();
    ask(1, "miss.example");
    wait_until("레인이 질의를 받지 않았습니다", || {
        !seen(&script.taken).is_empty()
    });
    ask(2, "hit.example");
    assert_eq!(answered(&client), Some(2));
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
    drop(server);
    assert_eq!(seen(&script.taken).len(), 1);
}

#[test]
fn every_worker_reads_again_once_the_reactor_is_off() {
    let script = Arc::new(Script::new(Finish::Answer));
    let (server, _, _) = server(script.clone(), 3, true);
    let readers = || server.readers();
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
    drop(server);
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
    drop(server);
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

struct SwitchingReactor {
    active: AtomicBool,
    asked: AtomicUsize,
    submitted: AtomicUsize,
    handled: AtomicUsize,
}

impl Handler for SwitchingReactor {
    fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        self.handled.fetch_add(1, Ordering::SeqCst);
        Some(response_to(request))
    }

    fn reactor_active(&self) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.active.load(Ordering::SeqCst)
    }

    fn lane<'a>(&'a self, _poller: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(self)
    }
}

impl Lane for &SwitchingReactor {
    fn submit(
        &mut self,
        packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _tag: Tag,
        _received: Instant,
        _now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        self.submitted.fetch_add(1, Ordering::SeqCst);
        echo(packet, out)
    }
}

#[test]
/// Reactor use changes when the config is replaced: reading it once at thread start would keep
/// queries away from a reactor turned on later. A lane that left the socket non-blocking would make
/// the synchronous loop's receives spin.
fn udp_worker_follows_the_reactor_switch_at_runtime() {
    let handler = Arc::new(SwitchingReactor {
        active: AtomicBool::new(false),
        asked: AtomicUsize::new(0),
        submitted: AtomicUsize::new(0),
        handled: AtomicUsize::new(0),
    });
    let (_server, client, addr) = server(handler.clone(), 1, true);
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
                .send_to(&query_wire(id, "switch.example"), addr)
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
}
