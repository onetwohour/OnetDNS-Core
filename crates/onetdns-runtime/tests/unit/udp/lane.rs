use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::Duration;

use onetdns_proto::Message;

use super::*;
use crate::testing::{
    config, id, loopback_client, query_wire, seen, server, wait_until, Finish, Script, LOOPBACK,
};
use crate::udp::{fallbacks, fallbacks_dropped, Shared};
use crate::UdpServer;

fn answered(client: &UdpSocket) -> Option<u16> {
    let mut wire = [0u8; 512];
    let (len, _) = client.recv_from(&mut wire).ok()?;
    let message = Message::parse(&wire[..len]).ok()?;
    message.header.response.then_some(message.header.id)
}

fn driven(
    script: &Arc<Script>,
    drain_until: Instant,
    test: impl FnOnce(&mut Driver<'_, Script>, &UdpSocket),
) {
    let sock = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let mut post = Post::new(&sock).unwrap();
    let shared = Shared {
        drain_until: drain_until.into(),
        ..Shared::default()
    };
    let fallbacks = fallbacks(sock, 1, script.clone(), Arc::new(shared)).unwrap();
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
    let (server, client, addr) = server(script.clone(), 3);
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
    let server = UdpServer::serve(sockets, &script, &config(1)).unwrap();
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
    let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let server = UdpServer::serve(vec![socket], &script, &config(1)).unwrap();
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
    let (server, client, addr) = server(script.clone(), 1);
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
    let (server, client, addr) = server(script.clone(), 1);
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
    script.assert_only_retries();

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
fn a_query_answered_at_once_after_waiting_is_sent() {
    let script = Arc::new(Script::new(Finish::Never));
    script.room.store(0, Ordering::SeqCst);
    let (_server, client, addr) = server(script.clone(), 1);
    client
        .send_to(&query_wire(1, "late.example"), addr)
        .unwrap();
    wait_until("자리가 없는 질의를 읽지 않았습니다", || {
        !seen(&script.full).is_empty()
    });
    script.room.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(answered(&client), Some(1));
}

#[test]
fn a_full_queue_drops_its_oldest() {
    let script = Arc::new(Script::new(Finish::Never));
    script.room.store(0, Ordering::SeqCst);
    driven(&script, Instant::now(), |driver, _| {
        let packet = query_wire(0, "miss.example");
        let intake = &mut driver.intake;
        intake.capacity = 2 * Held::bytes(packet.len());
        let dropped = fallbacks_dropped();
        for id in 1..=3 {
            leave_waiting(intake, id);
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

fn leave_waiting(intake: &mut Intake<'_>, id: u16) {
    let (packet, now) = (query_wire(id, "miss.example"), Now::read());
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let answered = intake.submit(&packet, LOOPBACK, now.instant, now, &mut writer);
    assert!(!answered && intake.busy());
}

#[test]
fn a_queue_gives_up_what_a_burst_took() {
    let script = Arc::new(Script::new(Finish::Never));
    script.room.store(0, Ordering::SeqCst);
    driven(&script, Instant::now(), |driver, _| {
        let intake = &mut driver.intake;
        for id in 0..100 {
            leave_waiting(intake, id);
        }
        script.room.store(usize::MAX, Ordering::SeqCst);
        assert_eq!(std::iter::from_fn(|| intake.next()).count(), 100);
        assert!(intake.waiting.capacity() < 50);
    });
}

#[test]
fn what_still_waits_when_a_drain_ends_counts_as_dropped() {
    let script = Arc::new(Script::new(Finish::Never));
    script.room.store(0, Ordering::SeqCst);
    driven(&script, Instant::now(), |driver, sock| {
        leave_waiting(&mut driver.intake, 1);
        let dropped = fallbacks_dropped();
        driver.drain(sock);
        assert!(fallbacks_dropped() > dropped, "버린 질의를 세지 않았습니다");
    });
}

#[test]
fn a_query_the_lane_declines_is_resolved_by_a_spare() {
    let script = Arc::new(Script::new(Finish::Never));
    script.declines.store(true, Ordering::SeqCst);
    let (server, client, addr) = server(script.clone(), 1);
    client
        .send_to(&query_wire(7, "miss.example"), addr)
        .unwrap();
    let answer = answered(&client);
    drop(server);
    assert_eq!(answer, Some(7), "레인이 받지 않은 질의에 답하지 않았습니다");
    assert_eq!(
        seen(&script.resolved),
        seen(&script.declined),
        "예비 워커가 푼 질의의 받은 시각이 바뀌었습니다"
    );
}

#[test]
fn a_query_the_lane_drops_gets_no_datagram() {
    let script = Arc::new(Script::new(Finish::Drop));
    let (_server, client, addr) = server(script.clone(), 1);
    let ask = |id, name| client.send_to(&query_wire(id, name), addr).unwrap();
    ask(1, "miss.example");
    wait_until("레인이 질의를 받지 않았습니다", || {
        !seen(&script.taken).is_empty()
    });
    ask(2, "hit.example");
    assert_eq!(answered(&client), Some(2));
}

#[test]
fn an_idle_lane_runs_only_when_it_is_woken() {
    let script = Arc::new(Script::new(Finish::Answer));
    let (server, client, addr) = server(script.clone(), 1);
    client
        .send_to(&query_wire(1, "miss.example"), addr)
        .unwrap();
    assert_eq!(answered(&client), Some(1));
    std::thread::sleep(Duration::from_millis(100));

    let rounds = script.rounds();
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(script.rounds(), rounds, "할 일이 없는데 깨어났습니다");
    wait_until("깨웠는데 레인이 돌지 않았습니다", || {
        server.wake();
        script.rounds() > rounds
    });
    drop(server);
}

#[test]
fn a_stop_waits_for_the_lane_and_no_longer() {
    let script = Arc::new(Script::new(Finish::Never));
    let (mut server, client, addr) = server(script.clone(), 1);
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
        leave_waiting(&mut driver.intake, 1);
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

#[test]
fn a_drain_gives_what_waits_its_turn() {
    let script = Arc::new(Script::new(Finish::Answer));
    script.room.store(0, Ordering::SeqCst);
    driven(&script, Instant::now() + DRAIN_LIMIT, |driver, sock| {
        leave_waiting(&mut driver.intake, 1);
        let full = script.clone();
        let opened = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            full.room.store(usize::MAX, Ordering::SeqCst);
        });
        driver.drain(sock);
        opened.join().unwrap();
        assert_eq!(seen(&script.taken).len(), 1);
    });
}

#[test]
fn a_drain_ends_on_time_though_nothing_wakes_the_lane() {
    let side = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let late = side.local_addr().unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(5));
        let _ = loopback_client().send_to(&[0], late);
    });
    let script = Arc::new(Script {
        side: Some(side),
        ..Script::new(Finish::Never)
    });
    let started = Instant::now();
    let drain = Duration::from_millis(100);
    driven(&script, started + drain, |driver, sock| {
        leave_waiting(&mut driver.intake, 1);
        driver.drain(sock);
    });
    let took = started.elapsed();
    assert!(
        (drain..Duration::from_secs(4)).contains(&took),
        "비우기가 {took:?} 걸렸습니다"
    );
}
