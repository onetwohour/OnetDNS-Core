use super::*;
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::MutexExt;

#[test]
fn notify_dispatcher_retries_until_a_matching_ack_arrives() {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    // Read timeout for the notification and its resends; shorter than the resend interval, the
    // read would end before a resend arrives.
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let target = NotifyRuntimeTarget {
        address: receiver.local_addr().unwrap(),
        tsig_key: None,
    };
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (sender, worker) = spawn_notify_worker(
        vec![target],
        NotifyRetryPolicy {
            initial: Duration::from_millis(300),
            retransmissions: 3,
        },
        shutdown.clone(),
    )
    .unwrap();
    let origin = onetdns_proto::Name::from_str("notify.test").unwrap();
    sender.enqueue(&origin, 7);

    let mut wire = [0u8; 2048];
    let (first_len, source) = receiver.recv_from(&mut wire).unwrap();
    let first = onetdns_proto::Message::parse(&wire[..first_len]).unwrap();
    assert_eq!(first.header.opcode, 4);
    assert!(!first.header.response);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while sender.queue.as_ref().unwrap().lock_recover().bell.is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "작업이 다음 일을 받을 때 깨울 종을 남기지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut wrong = onetdns_proto::Message::default();
    wrong.header.id = first.header.id.wrapping_add(1);
    wrong.header.response = true;
    wrong.header.opcode = 4;
    wrong.header.authoritative = true;
    wrong.questions = first.questions.clone();
    receiver
        .send_to(&wrong.try_encode().unwrap(), source)
        .unwrap();

    let (retry_len, retry_source) = receiver.recv_from(&mut wire).unwrap();
    let retry = onetdns_proto::Message::parse(&wire[..retry_len]).unwrap();
    assert_eq!(retry.header.id, first.header.id, "동일 transaction 재전송");
    let mut ack = onetdns_proto::Message::default();
    ack.header.id = retry.header.id;
    ack.header.response = true;
    ack.header.opcode = 4;
    ack.header.authoritative = true;
    ack.questions = retry.questions;
    receiver
        .send_to(&ack.try_encode().unwrap(), retry_source)
        .unwrap();

    // The interval doubles, so the next resend comes 600 ms after the first. The silence window
    // must be longer to show the resends really stopped, which also gives the sender that much
    // time to handle the ACK.
    receiver
        .set_read_timeout(Some(Duration::from_millis(900)))
        .unwrap();
    assert!(
        receiver.recv_from(&mut wire).is_err(),
        "일치하는 ACK 뒤에는 재전송을 중단해야 함"
    );
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    sender.wake();
    worker.join().unwrap();
}

#[test]
fn notify_dispatcher_requires_a_valid_tsig_ack_when_configured() {
    use onetdns_dnssec::tsig::{self, WireVerification};

    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    // Read timeout for the notification and its resends; shorter than the resend interval, the
    // read would end before a resend arrives.
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let key = tsig::TsigKey::new(
        onetdns_proto::Name::from_str("notify-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (sender, worker) = spawn_notify_worker(
        vec![NotifyRuntimeTarget {
            address: receiver.local_addr().unwrap(),
            tsig_key: Some(Arc::new(key.clone())),
        }],
        NotifyRetryPolicy {
            initial: Duration::from_millis(300),
            retransmissions: 2,
        },
        shutdown.clone(),
    )
    .unwrap();
    let origin = onetdns_proto::Name::from_str("signed-notify.test").unwrap();
    sender.enqueue(&origin, 9);

    let mut wire = [0u8; 2048];
    let (first_len, source) = receiver.recv_from(&mut wire).unwrap();
    let (stripped, verified) =
        match tsig::verify_wire_detailed(&wire[..first_len], &key, onetdns_core::unix_now(), None)
            .unwrap()
        {
            WireVerification::Valid { stripped, tsig } => (stripped, tsig),
            WireVerification::BadTime { .. } => panic!("fresh NOTIFY TSIG"),
        };
    let request = onetdns_proto::Message::parse(&stripped).unwrap();

    let mut unsigned_ack = onetdns_proto::Message::default();
    unsigned_ack.header.id = request.header.id;
    unsigned_ack.header.response = true;
    unsigned_ack.header.opcode = 4;
    unsigned_ack.header.authoritative = true;
    unsigned_ack.questions = request.questions.clone();
    receiver
        .send_to(&unsigned_ack.try_encode().unwrap(), source)
        .unwrap();

    let (retry_len, retry_source) = receiver.recv_from(&mut wire).unwrap();
    let retry_verified =
        match tsig::verify_wire_detailed(&wire[..retry_len], &key, onetdns_core::unix_now(), None)
            .unwrap()
        {
            WireVerification::Valid { tsig, .. } => tsig,
            WireVerification::BadTime { .. } => panic!("fresh retry TSIG"),
        };
    let mut signed_ack = unsigned_ack;
    tsig::sign_response_message(
        &mut signed_ack,
        &key,
        onetdns_core::unix_now(),
        &retry_verified,
    )
    .unwrap();
    receiver
        .send_to(&signed_ack.try_encode().unwrap(), retry_source)
        .unwrap();

    // Longer than the next resend, as in the test above.
    receiver
        .set_read_timeout(Some(Duration::from_millis(900)))
        .unwrap();
    assert!(receiver.recv_from(&mut wire).is_err());
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    sender.wake();
    worker.join().unwrap();
    assert_eq!(verified.mac().len(), 32);
}

/// The target refused our time; resending cannot change that until a clock is fixed.
#[test]
fn a_signed_badtime_refusal_ends_the_notification() {
    use onetdns_dnssec::tsig::{self, WireVerification};

    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let key = tsig::TsigKey::new(
        onetdns_proto::Name::from_str("clock-notify.test").unwrap(),
        vec![5; 32],
    )
    .unwrap();
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (sender, worker) = spawn_notify_worker(
        vec![NotifyRuntimeTarget {
            address: receiver.local_addr().unwrap(),
            tsig_key: Some(Arc::new(key.clone())),
        }],
        NotifyRetryPolicy {
            initial: Duration::from_millis(300),
            retransmissions: 2,
        },
        shutdown.clone(),
    )
    .unwrap();
    sender.enqueue(
        &onetdns_proto::Name::from_str("clock-notify.test").unwrap(),
        3,
    );

    let mut wire = [0u8; 2048];
    let (length, source) = receiver.recv_from(&mut wire).unwrap();
    // The target's clock runs 400 seconds behind ours.
    let target_now = onetdns_core::unix_now() - 400;
    let WireVerification::BadTime {
        stripped,
        tsig: request,
    } = tsig::verify_wire_detailed(&wire[..length], &key, target_now, None).unwrap()
    else {
        panic!("대상의 시계로는 NOTIFY 시각이 창 밖입니다");
    };
    let notify = onetdns_proto::Message::parse(&stripped).unwrap();
    let mut refusal = onetdns_proto::Message::default();
    refusal.header.id = notify.header.id;
    refusal.header.response = true;
    refusal.header.opcode = 4;
    refusal.header.rcode = 9;
    refusal.questions = notify.questions;
    tsig::sign_badtime_response(&mut refusal, &key, &request, target_now).unwrap();
    receiver
        .send_to(&refusal.try_encode().unwrap(), source)
        .unwrap();

    // Longer than the next resend, as in the tests above.
    receiver
        .set_read_timeout(Some(Duration::from_millis(900)))
        .unwrap();
    assert!(
        receiver.recv_from(&mut wire).is_err(),
        "시각을 거절한 대상에게는 다시 보내지 않습니다"
    );
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    sender.wake();
    worker.join().unwrap();
}

#[test]
fn an_ack_is_matched_by_its_header_id_before_its_signature() {
    use onetdns_dnssec::tsig::{self, WireVerification};

    let key = tsig::TsigKey::new(
        onetdns_proto::Name::from_str("ack-id.test").unwrap(),
        vec![3; 32],
    )
    .unwrap();
    let targets = [NotifyRuntimeTarget {
        address: "127.0.0.1:5300".parse().unwrap(),
        tsig_key: Some(Arc::new(key.clone())),
    }];
    let origin = onetdns_proto::Name::from_str("ack-id.test").unwrap();
    let outstanding = outstanding_notify(origin.clone(), 1, &targets[0], Duration::ZERO).unwrap();
    let job_key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: targets[0].address,
    };
    let WireVerification::Valid {
        stripped,
        tsig: request,
    } = tsig::verify_wire_detailed(&outstanding.wire, &key, onetdns_core::unix_now(), None)
        .unwrap()
    else {
        panic!("방금 서명한 NOTIFY 입니다");
    };
    let mut ack = onetdns_proto::Message::parse(&stripped).unwrap();
    ack.header.response = true;
    tsig::sign_response_message(&mut ack, &key, onetdns_core::unix_now(), &request).unwrap();
    let mut wire = ack.try_encode().unwrap();
    let answer =
        |wire: &[u8]| notify_ack(wire, targets[0].address, &job_key, &outstanding, &targets);
    assert_eq!(answer(&wire), Some(Ok(())));
    // The signature still carries the notification's ID; only the header differs.
    wire[..2].copy_from_slice(&outstanding.id.wrapping_add(1).to_be_bytes());
    assert_eq!(
        answer(&wire),
        None,
        "헤더 ID 가 다른 응답은 서명을 확인하기 전에 버립니다"
    );
}

#[test]
fn a_target_removed_while_its_notification_is_outstanding_is_dropped() {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let removed = NotifyRuntimeTarget {
        address: receiver.local_addr().unwrap(),
        tsig_key: None,
    };
    let origin = onetdns_proto::Name::from_str("removed.test").unwrap();
    let outstanding = outstanding_notify(origin.clone(), 1, &removed, Duration::ZERO).unwrap();
    let key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: removed.address,
    };
    let mut in_flight = InFlight::default();
    in_flight.insert(key, outstanding);
    notify_round(
        &mut in_flight,
        &mut NotifySockets([Some(socket), None]),
        std::collections::HashMap::new(),
        &[],
        NotifyRetryPolicy::default(),
    );
    assert!(
        in_flight.jobs.is_empty(),
        "목록에서 빠진 대상의 알림이 남았습니다"
    );
    receiver
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut wire = [0u8; 512];
    assert!(
        receiver.recv_from(&mut wire).is_err(),
        "목록에서 빠진 대상에 알림을 보냈습니다"
    );
}

#[test]
/// A worker that wakes late sees the resend time and the ack in the same round; choosing
/// resends before collecting acks would send the same notification to a target that already
/// answered.
fn notify_round_collects_arrived_acks_before_retransmitting() {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let targets = vec![NotifyRuntimeTarget {
        address: receiver.local_addr().unwrap(),
        tsig_key: None,
    }];
    let origin = onetdns_proto::Name::from_str("late-ack.test").unwrap();
    let mut outstanding =
        outstanding_notify(origin.clone(), 3, &targets[0], Duration::ZERO).unwrap();
    outstanding.transmissions = 1;

    let mut ack = onetdns_proto::Message::parse(&outstanding.wire).unwrap();
    ack.header.response = true;
    receiver
        .send_to(&ack.try_encode().unwrap(), socket.local_addr().unwrap())
        .unwrap();
    let mut wire = [0u8; 2048];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while socket.peek_from(&mut wire).is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "답이 알림 소켓에 닿지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: targets[0].address,
    };
    let mut in_flight = InFlight::default();
    in_flight.insert(key, outstanding);
    notify_round(
        &mut in_flight,
        &mut NotifySockets([Some(socket), None]),
        std::collections::HashMap::new(),
        &targets,
        NotifyRetryPolicy::default(),
    );
    assert!(in_flight.jobs.is_empty(), "도착한 답을 거두지 않았습니다");
    receiver
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert!(
        receiver.recv_from(&mut wire).is_err(),
        "답을 받은 알림을 다시 보냈습니다"
    );
}

#[test]
fn notify_pending_work_is_coalesced_per_zone_and_target() {
    let queue = Arc::new(Mutex::new(NotifyQueue::default()));
    let sender = NotifySender {
        queue: Some(queue.clone()),
        targets: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![
            NotifyRuntimeTarget {
                address: "127.0.0.1:5353".parse().unwrap(),
                tsig_key: None,
            },
        ]))),
    };
    let origin = onetdns_proto::Name::from_str("coalesce.test").unwrap();
    for serial in 1..=10_000 {
        sender.enqueue(&origin, serial);
    }
    let queue = queue.lock_recover();
    assert_eq!(
        queue.jobs.len(),
        1,
        "중복 변경 폭주가 큐 메모리를 늘리면 안 됨"
    );
    assert_eq!(queue.jobs.values().next().unwrap().serial, 10_000);
}

/// The worker sleeps until a ring; a job queued without one waits out the whole sleep.
#[test]
fn a_queued_job_rings_the_waiting_worker_once_and_no_target_rings_nothing() {
    let bell = onetdns_core::poll::Bell::new().unwrap();
    let queue = Arc::new(Mutex::new(NotifyQueue {
        bell: Some(bell.addr()),
        ..NotifyQueue::default()
    }));
    let targets = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(Vec::new())));
    let sender = NotifySender {
        queue: Some(queue.clone()),
        targets: targets.clone(),
    };
    let origin = onetdns_proto::Name::from_str("ring.test").unwrap();
    sender.enqueue(&origin, 1);
    assert!(
        !onetdns_core::poll::readable(bell.socket(), Duration::from_millis(100)).unwrap(),
        "대상이 없는데 작업을 깨웠습니다"
    );
    assert!(queue.lock_recover().bell.is_some());
    assert!(sender.queued().is_empty(), "대상이 없는데 큐에 넣었습니다");

    targets.store(Arc::new(vec![NotifyRuntimeTarget {
        address: "192.0.2.1:53".parse().unwrap(),
        tsig_key: None,
    }]));
    sender.enqueue(&origin, 2);
    sender.enqueue(&origin, 3);
    assert!(
        onetdns_core::poll::readable(bell.socket(), Duration::from_secs(5)).unwrap(),
        "기다리는 작업을 깨우지 않았습니다"
    );
    let mut rings = 0;
    let mut buf = [0u8; 8];
    while bell.socket().recv_from(&mut buf).is_ok() {
        rings += 1;
    }
    assert_eq!(rings, 1, "한 번 깨운 작업을 다시 깨웠습니다");
    assert_eq!(sender.queued(), [("ring.test".to_owned(), 3)]);
}

/// Every job sits once in each index, so removing it leaves nothing behind.
#[test]
fn in_flight_keeps_its_indexes_in_step_with_its_jobs() {
    let v4 = NotifyRuntimeTarget {
        address: "192.0.2.1:53".parse().unwrap(),
        tsig_key: None,
    };
    let v6 = NotifyRuntimeTarget {
        address: "[2001:db8::1]:53".parse().unwrap(),
        tsig_key: None,
    };
    let origin = onetdns_proto::Name::from_str("index.test").unwrap();
    let key = |target: &NotifyRuntimeTarget| NotifyJobKey {
        origin: origin.canonical_key(),
        target: target.address,
    };
    let job = |target, delay| outstanding_notify(origin.clone(), 1, target, delay).unwrap();
    let mut in_flight = InFlight::default();
    in_flight.insert(key(&v4), job(&v4, Duration::ZERO));
    in_flight.insert(key(&v6), job(&v6, Duration::from_secs(60)));
    in_flight.insert(key(&v4), job(&v4, Duration::ZERO));
    let entries = |in_flight: &InFlight| {
        (
            in_flight.due.len(),
            in_flight.by_reply.values().map(Vec::len).sum::<usize>(),
            in_flight.families,
        )
    };
    assert_eq!(
        entries(&in_flight),
        (2, 2, [1, 1]),
        "교체한 알림이 남았습니다"
    );

    let now = std::time::Instant::now();
    let mut handed = Vec::new();
    in_flight.send_due(now, |key, _| {
        handed.push(key.target);
        Some(now + Duration::from_secs(1))
    });
    assert_eq!(handed, [v4.address], "때가 되지 않은 알림을 넘겼습니다");
    assert_eq!(in_flight.next_due(), Some(now + Duration::from_secs(1)));

    assert!(in_flight.remove(&key(&v4)).is_some());
    assert_eq!(
        entries(&in_flight),
        (1, 1, [0, 1]),
        "다시 잡은 일정이 남았습니다"
    );
    in_flight.send_due(now + Duration::from_secs(120), |_, _| None);
    assert!(in_flight.jobs.is_empty());
    assert_eq!(
        entries(&in_flight),
        (0, 0, [0, 0]),
        "포기한 알림이 남았습니다"
    );
}

/// Message IDs are random per notification, so two in flight to one target can share one.
#[test]
fn an_answer_finds_its_notification_among_those_sharing_its_id() {
    let target = NotifyRuntimeTarget {
        address: "192.0.2.1:53".parse().unwrap(),
        tsig_key: None,
    };
    let mut in_flight = InFlight::default();
    for zone in ["a.test", "b.test"] {
        let origin = onetdns_proto::Name::from_str(zone).unwrap();
        let mut job = outstanding_notify(origin.clone(), 1, &target, Duration::ZERO).unwrap();
        job.id = 7;
        job.wire = notify_wire(&origin, 7, &target).unwrap().0;
        let key = NotifyJobKey {
            origin: origin.canonical_key(),
            target: target.address,
        };
        in_flight.insert(key, job);
    }
    let mut ack = onetdns_proto::Message::parse(
        &notify_wire(
            &onetdns_proto::Name::from_str("b.test").unwrap(),
            7,
            &target,
        )
        .unwrap()
        .0,
    )
    .unwrap();
    ack.header.response = true;
    let wire = ack.try_encode().unwrap();
    let targets = [target.clone()];
    let (key, verdict) = in_flight
        .answered(&wire, target.address, &targets)
        .expect("같은 ID 를 쓰는 알림 가운데 답의 영역을 찾지 못했습니다");
    assert_eq!(
        key.origin,
        onetdns_proto::Name::from_str("b.test")
            .unwrap()
            .canonical_key()
    );
    assert!(verdict.is_ok());
    assert!(
        in_flight
            .answered(&wire, "192.0.2.2:53".parse().unwrap(), &targets)
            .is_none(),
        "다른 주소에서 온 답을 받았습니다"
    );
}

#[test]
fn notify_sockets_are_open_only_for_families_in_flight() {
    let target = NotifyRuntimeTarget {
        address: "127.0.0.1:53".parse().unwrap(),
        tsig_key: None,
    };
    let origin = onetdns_proto::Name::from_str("socket.test").unwrap();
    let key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: target.address,
    };
    let mut in_flight = InFlight::default();
    let mut sockets = NotifySockets::default();
    sockets.fit(&in_flight);
    assert_eq!(
        sockets.open().count(),
        0,
        "알릴 것이 없는데 소켓을 열었습니다"
    );

    in_flight.insert(
        key.clone(),
        outstanding_notify(origin, 1, &target, Duration::ZERO).unwrap(),
    );
    sockets.fit(&in_flight);
    assert!(sockets.for_target(target.address).is_some());
    assert_eq!(
        sockets.open().count(),
        1,
        "알림이 없는 주소 체계의 소켓을 열었습니다"
    );

    in_flight.remove(&key);
    sockets.fit(&in_flight);
    assert_eq!(
        sockets.open().count(),
        0,
        "알림이 끝났는데 소켓을 닫지 않았습니다"
    );
}

#[test]
fn notify_dispatcher_uses_an_ipv6_socket_for_ipv6_targets() {
    let Ok(receiver) = std::net::UdpSocket::bind("[::1]:0") else {
        return;
    };
    // With zero retransmissions, a missed first notification never comes again, so the timeout
    // is generous for slow machines.
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (sender, worker) = spawn_notify_worker(
        vec![NotifyRuntimeTarget {
            address: receiver.local_addr().unwrap(),
            tsig_key: None,
        }],
        NotifyRetryPolicy {
            initial: Duration::from_millis(100),
            retransmissions: 0,
        },
        shutdown.clone(),
    )
    .unwrap();
    sender.enqueue(&onetdns_proto::Name::from_str("notify-v6.test").unwrap(), 1);
    let mut wire = [0u8; 2048];
    let (length, _) = receiver.recv_from(&mut wire).unwrap();
    let request = onetdns_proto::Message::parse(&wire[..length]).unwrap();
    assert_eq!(request.questions[0].name.to_ascii_lower(), "notify-v6.test");
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    sender.wake();
    worker.join().unwrap();
}
