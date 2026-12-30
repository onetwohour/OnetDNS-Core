use super::*;
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::MutexExt;

impl NotifySender {
    /// Queues for one target and sends nothing, so a test can read what was queued.
    pub(crate) fn queue_only() -> Self {
        Self {
            queue: Arc::default(),
            targets: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![
                NotifyRuntimeTarget {
                    address: std::net::SocketAddr::from(([192, 0, 2, 1], 53)),
                    tsig_key: None,
                },
            ]))),
        }
    }

    /// The zones queued and their serials, lowercase and sorted.
    pub(crate) fn queued(&self) -> Vec<(String, u32)> {
        let mut queued: Vec<(String, u32)> = self
            .queue
            .lock_recover()
            .jobs
            .values()
            .map(|job| (job.origin.to_ascii_lower(), job.serial))
            .collect();
        queued.sort();
        queued
    }
}

#[test]
fn notify_dispatcher_retries_until_a_matching_ack_arrives() {
    let receiver = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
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
    while sender.queue.lock_recover().bell.is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "작업은 다음 일을 기다릴 때 자기를 깨울 Bell 주소를 남겨야 합니다"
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
    stop_worker(&shutdown, worker);
}

#[test]
fn notify_dispatcher_requires_a_valid_tsig_ack_when_configured() {
    use onetdns_dnssec::tsig::{self, WireVerification};

    let receiver = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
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
    stop_worker(&shutdown, worker);
    assert_eq!(verified.mac().len(), 32);
}

/// The target refused our time; resending cannot change that until a clock is fixed.
#[test]
fn a_signed_badtime_refusal_ends_the_notification() {
    use onetdns_dnssec::tsig::{self, WireVerification};

    let receiver = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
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
    stop_worker(&shutdown, worker);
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
    let mut outstanding = OutstandingNotify::new(origin.clone(), 1, Instant::now());
    let request = outstanding.request(&targets[0]).unwrap().to_vec();
    let job_key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: targets[0].address,
    };
    let WireVerification::Valid {
        stripped,
        tsig: request,
    } = tsig::verify_wire_detailed(&request, &key, onetdns_core::unix_now(), None).unwrap()
    else {
        panic!("방금 서명한 NOTIFY 입니다");
    };
    let mut ack = onetdns_proto::Message::parse(&stripped).unwrap();
    ack.header.response = true;
    tsig::sign_response_message(&mut ack, &key, onetdns_core::unix_now(), &request).unwrap();
    let mut wire = ack.try_encode().unwrap();
    let answer = |wire: &[u8]| notify_ack(wire, targets[0].address, &job_key, &outstanding);
    assert_eq!(answer(&wire), Some(NotifyAnswer::Acknowledged));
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
    let receiver = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let removed = NotifyRuntimeTarget {
        address: receiver.local_addr().unwrap(),
        tsig_key: None,
    };
    let origin = onetdns_proto::Name::from_str("removed.test").unwrap();
    let outstanding = OutstandingNotify::new(origin.clone(), 1, Instant::now());
    let key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: removed.address,
    };
    let mut outbox = Outbox::default();
    outbox.insert(key, outstanding);
    queue_change(&mut outbox, "waiting.test", &removed, 1, Instant::now());
    notify_round(
        &mut outbox,
        &mut NotifySockets([Some(socket), None]),
        HashMap::new(),
        &[],
        NotifyRetryPolicy::default(),
    );
    assert!(
        outbox.jobs.is_empty() && outbox.lanes.is_empty(),
        "목록에서 빠진 대상의 알림이나 기다리던 알림이 남았습니다"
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
    let receiver = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let targets = vec![NotifyRuntimeTarget {
        address: receiver.local_addr().unwrap(),
        tsig_key: None,
    }];
    let origin = onetdns_proto::Name::from_str("late-ack.test").unwrap();
    let mut outstanding = OutstandingNotify::new(origin.clone(), 3, Instant::now());
    let request = outstanding.request(&targets[0]).unwrap().to_vec();
    outstanding.transmissions = 1;
    outstanding.sent = Some(Instant::now());

    let mut ack = onetdns_proto::Message::parse(&request).unwrap();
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
    let mut outbox = Outbox::default();
    outbox.insert(key, outstanding);
    notify_round(
        &mut outbox,
        &mut NotifySockets([Some(socket), None]),
        HashMap::new(),
        &targets,
        NotifyRetryPolicy::default(),
    );
    assert!(outbox.jobs.is_empty(), "도착한 답을 거두지 않았습니다");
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
        queue: queue.clone(),
        targets: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![
            NotifyRuntimeTarget {
                address: "127.0.0.1:5353".parse().unwrap(),
                tsig_key: None,
            },
        ]))),
    };
    let origin = onetdns_proto::Name::from_str("coalesce.test").unwrap();
    sender.enqueue(&origin, 1);
    let after_first = Instant::now();
    for serial in 2..=10_000 {
        sender.enqueue(&origin, serial);
    }
    let queue = queue.lock_recover();
    assert_eq!(
        queue.jobs.len(),
        1,
        "중복 변경 폭주가 큐 메모리를 늘리면 안 됨"
    );
    let job = queue.jobs.values().next().unwrap();
    assert_eq!(job.serial, 10_000);
    assert!(
        job.queued <= after_first,
        "이어지는 변경이 첫 변경의 알림을 미루면 안 됩니다"
    );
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
        queue: queue.clone(),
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

/// Every job sits once in each index and holds at most one place in its target's window, so
/// removing it leaves nothing behind.
#[test]
fn the_outbox_keeps_its_indexes_in_step_with_its_jobs() {
    let v4 = target("192.0.2.1:53");
    let v6 = target("[2001:db8::1]:53");
    let key = |target: &NotifyRuntimeTarget| NotifyJobKey {
        origin: origin("index.test"),
        target: target.address,
    };
    let job = |_: &NotifyRuntimeTarget, due| {
        let name = onetdns_proto::Name::from_str("index.test").unwrap();
        OutstandingNotify::new(name, 1, due)
    };
    let start = Instant::now();
    let mut outbox = Outbox::default();
    outbox.insert(key(&v4), job(&v4, start));
    outbox.insert(key(&v6), job(&v6, start + Duration::from_secs(60)));
    outbox.insert(key(&v4), job(&v4, start));
    let entries = |outbox: &Outbox| {
        (
            outbox.due.len(),
            outbox.by_reply.values().map(Vec::len).sum::<usize>(),
            outbox.families,
            outbox
                .lanes
                .values()
                .map(|lane| lane.window.in_flight())
                .sum::<usize>(),
        )
    };
    assert_eq!(
        entries(&outbox),
        (2, 2, [1, 1], 2),
        "교체한 알림이 남았습니다"
    );

    let now = Instant::now();
    let initial = NotifyRetryPolicy::default().initial;
    let mut handed = Vec::new();
    outbox.send_due(now, initial, |key, _, _| {
        handed.push(key.target);
        Some(now + Duration::from_secs(1))
    });
    assert_eq!(handed, [v4.address], "때가 되지 않은 알림을 넘겼습니다");
    assert_eq!(outbox.next_due(), Some(now + Duration::from_secs(1)));

    assert!(outbox.remove(&key(&v4)).is_some());
    assert_eq!(
        entries(&outbox),
        (1, 1, [0, 1], 1),
        "다시 잡은 일정이나 창의 자리가 남았습니다"
    );
    outbox.send_due(now + Duration::from_secs(120), initial, |_, _, _| None);
    assert!(outbox.jobs.is_empty());
    assert_eq!(
        entries(&outbox),
        (0, 0, [0, 0], 0),
        "포기한 알림이 남았습니다"
    );
}

/// Message IDs are random per notification, so two in flight to one target can share one.
#[test]
fn an_answer_finds_its_notification_among_those_sharing_its_id() {
    let target = target("192.0.2.1:53");
    let mut outbox = Outbox::default();
    for zone in ["a.test", "b.test", "unsent.test"] {
        let origin = onetdns_proto::Name::from_str(zone).unwrap();
        let mut job = OutstandingNotify::new(origin.clone(), 1, Instant::now());
        job.id = 7;
        job.request(&target).unwrap();
        if zone != "unsent.test" {
            job.transmissions = 1;
            job.sent = Some(Instant::now());
        }
        let key = NotifyJobKey {
            origin: origin.canonical_key(),
            target: target.address,
        };
        outbox.insert(key, job);
    }
    let ack = |zone: &str| {
        let name = onetdns_proto::Name::from_str(zone).unwrap();
        let wire = notify_request(&name, 7, &target).unwrap().wire;
        let mut ack = onetdns_proto::Message::parse(&wire).unwrap();
        ack.header.response = true;
        ack.try_encode().unwrap()
    };
    let (key, verdict) = outbox
        .answered(&ack("b.test"), target.address)
        .expect("같은 ID 를 쓰는 알림 가운데 답의 영역을 찾지 못했습니다");
    assert_eq!(key.origin, origin("b.test"));
    assert_eq!(verdict, NotifyAnswer::Acknowledged);
    assert!(
        outbox
            .answered(&ack("b.test"), "192.0.2.2:53".parse().unwrap())
            .is_none(),
        "다른 주소에서 온 답을 받았습니다"
    );
    assert!(
        outbox
            .answered(&ack("unsent.test"), target.address)
            .is_none(),
        "아직 보내지 않은 알림의 답을 받았습니다"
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
    let mut outbox = Outbox::default();
    let mut sockets = NotifySockets::default();
    assert_eq!(
        sockets.open().count(),
        0,
        "알릴 것이 없는데 소켓을 열었습니다"
    );

    outbox.insert(
        key.clone(),
        OutstandingNotify::new(origin, 1, Instant::now()),
    );
    sockets.for_target(target.address).unwrap();
    sockets.close_idle(&outbox);
    assert_eq!(
        sockets.open().count(),
        1,
        "알림이 나가 있는 주소 체계의 소켓을 닫았거나, 다른 주소 체계의 소켓을 열었습니다"
    );

    outbox.remove(&key);
    sockets.close_idle(&outbox);
    assert_eq!(
        sockets.open().count(),
        0,
        "알림이 끝났는데 소켓을 닫지 않았습니다"
    );
}

#[test]
fn notify_dispatcher_uses_an_ipv6_socket_for_ipv6_targets() {
    let Ok(receiver) = onetdns_core::udp::bind((std::net::Ipv6Addr::LOCALHOST, 0)) else {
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
    stop_worker(&shutdown, worker);
}

#[test]
fn a_stop_wakes_an_idle_worker_at_once() {
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (_sender, worker) =
        spawn_notify_worker(Vec::new(), NotifyRetryPolicy::default(), shutdown.clone()).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let stopped = Instant::now();
    stop_worker(&shutdown, worker);
    assert!(
        stopped.elapsed() < SHUTDOWN_POLL / 2,
        "멈추라는 신호로 깨우면 기다리지 않고 바로 멈춰야 합니다: {:?}",
        stopped.elapsed()
    );
}

/// Stops the worker the way a generation does, failing instead of hanging if it never wakes.
fn stop_worker(shutdown: &std::sync::atomic::AtomicBool, worker: std::thread::JoinHandle<()>) {
    crate::threads::raise(shutdown);
    crate::testing::wait_until(
        "작업자가 멈추라는 신호에 깨지 않았습니다",
        || worker.is_finished(),
    );
    worker.join().unwrap();
}

fn target(address: &str) -> NotifyRuntimeTarget {
    NotifyRuntimeTarget {
        address: address.parse().unwrap(),
        tsig_key: None,
    }
}

fn origin(zone: &str) -> Vec<u8> {
    onetdns_proto::Name::from_str(zone).unwrap().canonical_key()
}

/// A change to `zone` for `target`, first made at `queued`, as the worker takes it from the queue.
fn queue_change(
    outbox: &mut Outbox,
    zone: &str,
    target: &NotifyRuntimeTarget,
    serial: u32,
    queued: Instant,
) {
    let key = NotifyJobKey {
        origin: origin(zone),
        target: target.address,
    };
    let origin = onetdns_proto::Name::from_str(zone).unwrap();
    outbox.queue(
        key,
        NotifyJob {
            origin,
            serial,
            queued,
        },
    );
}

/// One round in the order `notify_round` takes it, without the wire: every notification sent to a
/// target in `answering` is answered first. Returns the zones that went out for the first time.
fn round(
    outbox: &mut Outbox,
    targets: &[NotifyRuntimeTarget],
    answering: &[std::net::SocketAddr],
    now: Instant,
) -> Vec<(std::net::SocketAddr, String)> {
    let answered: Vec<NotifyJobKey> = outbox
        .jobs
        .iter()
        .filter(|(key, job)| answering.contains(&key.target) && job.sent.is_some())
        .map(|(key, _)| key.clone())
        .collect();
    for key in answered {
        outbox.answer(&key, now);
    }
    let initial = NotifyRetryPolicy::default().initial;
    let mut first = Vec::new();
    let mut send = |key: &NotifyJobKey, job: &mut OutstandingNotify, timeout| {
        job.transmissions += 1;
        if job.sent.is_none() {
            first.push((key.target, job.origin.to_ascii_lower()));
        }
        job.sent = Some(now);
        Some(now + timeout)
    };
    outbox.send_due(now, initial, &mut send);
    outbox.admit(targets, initial);
    outbox.send_due(now, initial, &mut send);
    first.sort();
    first
}

/// A burst to one target leaves as its answers come back: one at first, then one more for each
/// answer, up to the fewest in flight that send the whole burst within one resend interval. A
/// target that does not answer gets one new notification per resend interval and holds back no
/// other.
#[test]
fn a_burst_leaves_as_answers_come_back() {
    let near = target("192.0.2.1:53");
    let far = target("192.0.2.2:53");
    let targets = [near.clone(), far.clone()];
    let start = Instant::now();
    let mut outbox = Outbox::default();
    for index in 0..40 {
        for target in &targets {
            queue_change(&mut outbox, &format!("z{index:02}.test"), target, 1, start);
        }
    }
    // `near` answers in each round what it was sent in the one before, 100ms earlier, so 4 in
    // flight send the 40 within the 1s resend interval.
    let rounds: Vec<_> = (0..13u64)
        .map(|step| {
            let now = start + Duration::from_millis(1000 + 100 * step);
            round(&mut outbox, &targets, &[near.address], now)
        })
        .collect();
    let sent_to = |address| {
        rounds
            .iter()
            .map(|sent| sent.iter().filter(|(to, _)| *to == address).count())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        sent_to(near.address),
        [1, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 1, 0],
        "답 하나마다 하나씩 넓히다가, 몰린 알림을 재전송 간격 안에 보낼 만큼에서 멈춰야 합니다. 보낼수록 창이 줄면 안 됩니다"
    );
    assert_eq!(
        sent_to(far.address),
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
        "답하지 않는 대상에는 재전송 간격마다 새 알림을 하나씩만 보내야 합니다"
    );
    let near_order: Vec<String> = rounds
        .iter()
        .flatten()
        .filter(|(to, _)| *to == near.address)
        .map(|(_, zone)| zone.clone())
        .collect();
    let queued_order: Vec<String> = (0..40).map(|index| format!("z{index:02}.test")).collect();
    assert_eq!(near_order, queued_order, "기다린 순서대로 보내야 합니다");
    assert!(
        !outbox.lanes.contains_key(&near.address),
        "보낼 것이 없는 대상의 창이 남았습니다"
    );
}

/// The notification carries no serial, so a change merges into its zone's notification while that
/// waits or is not yet sent. One already sent may have reached the target before the change, so
/// the change goes out anew, behind the notifications already waiting.
#[test]
fn a_change_merges_until_sent_then_goes_out_anew_behind_the_waiting_ones() {
    let near = target("192.0.2.1:53");
    let targets = [near.clone()];
    let start = Instant::now();
    let mut outbox = Outbox::default();
    for zone in ["a.test", "b.test", "c.test"] {
        queue_change(&mut outbox, zone, &near, 1, start);
    }
    assert!(
        round(&mut outbox, &targets, &[], start).is_empty(),
        "변경을 모으는 동안에는 보내지 않습니다"
    );
    queue_change(&mut outbox, "a.test", &near, 2, start);
    queue_change(&mut outbox, "b.test", &near, 2, start);
    let lane = &outbox.lanes[&near.address];
    let a = NotifyJobKey {
        origin: origin("a.test"),
        target: near.address,
    };
    assert_eq!(
        (
            outbox.jobs[&a].serial,
            lane.window.in_flight(),
            lane.waiting[&origin("b.test")].serial,
            lane.order.iter().cloned().collect::<Vec<_>>(),
        ),
        (2, 1, 2, vec![origin("b.test"), origin("c.test")]),
        "보내기 전의 알림에는 새 변경을 합쳐야 합니다"
    );

    let now = start + NOTIFY_COALESCE_DELAY;
    assert_eq!(
        round(&mut outbox, &targets, &[], now),
        [(near.address, "a.test".to_owned())]
    );
    queue_change(&mut outbox, "a.test", &near, 3, now);
    let lane = &outbox.lanes[&near.address];
    assert_eq!(
        (
            outbox.jobs.contains_key(&a),
            lane.window.in_flight(),
            lane.order.iter().cloned().collect::<Vec<_>>(),
        ),
        (
            false,
            0,
            vec![origin("b.test"), origin("c.test"), origin("a.test")]
        ),
        "보낸 알림 뒤의 변경은 기다리는 알림 뒤에 새로 서야 합니다"
    );
    assert_eq!(
        round(&mut outbox, &targets, &[], now),
        [(near.address, "b.test".to_owned())]
    );
}

/// An answer to a resent notification could be to any copy, so it neither times the round trip
/// nor widens the window (Karn's rule).
#[test]
fn only_a_notification_sent_once_times_the_round_trip() {
    let near = target("192.0.2.1:53");
    let targets = [near.clone()];
    let start = Instant::now();
    let mut outbox = Outbox::default();
    for index in 0..100 {
        queue_change(&mut outbox, &format!("z{index:02}.test"), &near, 1, start);
    }
    let first = start + Duration::from_secs(1);
    round(&mut outbox, &targets, &[], first);
    let resent = first + Duration::from_secs(1);
    assert_eq!(
        round(&mut outbox, &targets, &[], resent),
        [(near.address, "z01.test".to_owned())],
        "다시 보낸 알림은 창의 자리를 다음 알림에 넘겨야 합니다"
    );
    let late = resent + Duration::from_millis(100);
    let z00 = NotifyJobKey {
        origin: origin("z00.test"),
        target: near.address,
    };
    assert!(outbox.answer(&z00, late).is_some());
    let window = &outbox.lanes[&near.address].window;
    assert_eq!(
        (window.round_trip(), window.in_flight()),
        (None, 1),
        "다시 보낸 알림의 답으로 응답 시간을 재면 안 됩니다"
    );
    assert!(
        round(&mut outbox, &targets, &[], late).is_empty(),
        "다시 보낸 알림의 답으로 창을 넓히면 안 됩니다"
    );
    round(&mut outbox, &targets, &[near.address], late);
    assert_eq!(
        outbox.lanes[&near.address].window.round_trip(),
        Some(Duration::from_millis(100)),
        "한 번 보낸 알림의 답은 응답 시간을 재야 합니다"
    );
}

/// A target that answers only after its timeout would have every notification resent, and Karn's
/// rule would never time its round trip. The timeout doubles when a notification waits it out and
/// stays doubled, so the next one is answered before it is resent.
#[test]
fn a_target_slower_than_its_timeout_gets_its_round_trip_timed() {
    let slow = target("192.0.2.1:53");
    let targets = [slow.clone()];
    let initial = NotifyRetryPolicy::default().initial;
    let start = Instant::now();
    let mut outbox = Outbox::default();
    queue_change(&mut outbox, "a.test", &slow, 1, start);
    let first = start + Duration::from_secs(1);
    round(&mut outbox, &targets, &[], first);
    let expired = first + Duration::from_secs(1);
    round(&mut outbox, &targets, &[], expired);
    assert_eq!(
        outbox.lanes[&slow.address].window.timeout(initial),
        Duration::from_secs(2),
        "답 없이 재전송 시간이 다 지나면 그 시간을 두 배로 늘리고, 다시 보낸 알림만 남은 대상의 창도 지켜야 합니다"
    );

    queue_change(&mut outbox, "b.test", &slow, 1, expired);
    let sent = expired + NOTIFY_COALESCE_DELAY;
    assert_eq!(
        round(&mut outbox, &targets, &[], sent),
        [(slow.address, "b.test".to_owned())]
    );
    let b = NotifyJobKey {
        origin: origin("b.test"),
        target: slow.address,
    };
    round(&mut outbox, &targets, &[], sent + initial);
    assert_eq!(
        outbox.jobs[&b].transmissions, 1,
        "늘린 재전송 시간이 지나기 전에는 다시 보내지 않아야 합니다"
    );

    // The target answers 1.5s after each notification.
    assert!(outbox
        .answer(&b, sent + Duration::from_millis(1500))
        .is_some());
    let window = &outbox.lanes[&slow.address].window;
    assert_eq!(
        (window.round_trip(), window.timeout(initial)),
        (
            Some(Duration::from_millis(1500)),
            Duration::from_millis(4500)
        ),
        "늘린 시간 안에 온 답은 응답 시간을 재고, 잰 값으로 재전송 시간을 정해야 합니다"
    );
}

/// The window sends a target's burst within the target's resend timeout, the delay one lost
/// notification already costs.
#[test]
fn a_burst_is_paced_over_its_targets_resend_timeout() {
    let slow = target("192.0.2.1:53");
    let initial = NotifyRetryPolicy::default().initial;
    let start = Instant::now();
    let mut outbox = Outbox::default();
    for index in 0..10 {
        queue_change(&mut outbox, &format!("z{index}.test"), &slow, 1, start);
    }
    let window = &mut outbox.lanes.get_mut(&slow.address).unwrap().window;
    for _ in 0..4 {
        window.departed();
        window.landed(Some(Duration::from_secs(4)));
    }
    // SRTT 4s and RTTVAR 2s x (3/4)^3 make a 7.375s timeout, within which 6 in flight send the 10.
    assert_eq!(window.timeout(initial), Duration::from_millis(7375));
    outbox.admit(&[slow.clone()], initial);
    assert_eq!(
        outbox.lanes[&slow.address].window.in_flight(),
        6,
        "창은 몰린 알림을 대상의 재전송 시간 안에 보낼 만큼이어야 합니다"
    );
}

/// The zones that reach `receiver`, `count` datagrams of them, sorted.
fn received(receiver: &std::net::UdpSocket, count: usize) -> Vec<String> {
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire = [0u8; 512];
    let mut zones: Vec<String> = (0..count)
        .map(|_| {
            let (length, _) = receiver.recv_from(&mut wire).unwrap();
            let message = onetdns_proto::Message::parse(&wire[..length]).unwrap();
            message.questions[0].name.to_ascii_lower()
        })
        .collect();
    zones.sort();
    zones
}

/// With nothing else in flight no socket is open, so the round that lets in a notification already
/// past its delay must open one before sending it.
#[test]
fn a_notification_let_in_when_due_goes_out_in_that_round() {
    let receiver = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let targets = [target(&receiver.local_addr().unwrap().to_string())];
    let mut outbox = Outbox::default();
    queue_change(&mut outbox, "due.test", &targets[0], 1, Instant::now());
    std::thread::sleep(NOTIFY_COALESCE_DELAY);
    notify_round(
        &mut outbox,
        &mut NotifySockets::default(),
        HashMap::new(),
        &targets,
        NotifyRetryPolicy::default(),
    );
    let key = NotifyJobKey {
        origin: origin("due.test"),
        target: targets[0].address,
    };
    assert_eq!(
        outbox.jobs.get(&key).map(|job| job.transmissions),
        Some(1),
        "들인 라운드에 보내지 않았거나, 소켓이 없어 포기했습니다"
    );
    assert_eq!(received(&receiver, 1), ["due.test"]);
}

/// A resend gives up its place before waiting notifications are let in, so the next one goes out
/// in the same round instead of at the next wake.
#[test]
fn a_resend_hands_its_place_on_in_the_same_round() {
    let receiver = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let targets = [target(&receiver.local_addr().unwrap().to_string())];
    let key = |zone| NotifyJobKey {
        origin: origin(zone),
        target: targets[0].address,
    };
    let name = onetdns_proto::Name::from_str("lost.test").unwrap();
    let mut lost = OutstandingNotify::new(name, 1, Instant::now());
    lost.transmissions = 1;
    lost.sent = Some(Instant::now());
    let mut outbox = Outbox::default();
    outbox.insert(key("lost.test"), lost);
    queue_change(&mut outbox, "next.test", &targets[0], 1, Instant::now());
    std::thread::sleep(NOTIFY_COALESCE_DELAY);
    let resent = Instant::now();
    notify_round(
        &mut outbox,
        &mut NotifySockets([Some(socket), None]),
        HashMap::new(),
        &targets,
        NotifyRetryPolicy::default(),
    );
    let transmissions = |zone| outbox.jobs.get(&key(zone)).map(|job| job.transmissions);
    assert_eq!(
        (transmissions("lost.test"), transmissions("next.test")),
        (Some(2), Some(1)),
        "다시 보낸 알림이 비운 자리로 다음 알림을 같은 라운드에 보내야 합니다"
    );
    assert!(
        outbox.jobs[&key("lost.test")]
            .sent
            .is_some_and(|sent| sent >= resent),
        "다시 보낸 알림은 기다린 시간을 마지막으로 보낸 때부터 재야 합니다"
    );
    assert_eq!(
        outbox.lanes[&targets[0].address].window.limit(),
        Some(1),
        "다시 보내야 했던 알림은 창을 그때 나가 있던 수의 절반으로 줄여야 합니다"
    );
    assert_eq!(received(&receiver, 2), ["lost.test", "next.test"]);
}

fn tsig_key(secret: u8) -> Arc<onetdns_dnssec::tsig::TsigKey> {
    let name = onetdns_proto::Name::from_str("notify-key.test").unwrap();
    Arc::new(onetdns_dnssec::tsig::TsigKey::new(name, vec![secret; 32]).unwrap())
}

fn keyed(key: &Arc<onetdns_dnssec::tsig::TsigKey>) -> NotifyRuntimeTarget {
    NotifyRuntimeTarget {
        tsig_key: Some(key.clone()),
        ..target("192.0.2.1:53")
    }
}

/// The answer a target signed with `key` gives to `request`.
fn signed_answer(request: &[u8], key: &onetdns_dnssec::tsig::TsigKey) -> Vec<u8> {
    use onetdns_dnssec::tsig::{self, WireVerification};
    let Ok(WireVerification::Valid { stripped, tsig }) =
        tsig::verify_wire_detailed(request, key, onetdns_core::unix_now(), None)
    else {
        panic!("그 키로 서명한 NOTIFY 가 아닙니다");
    };
    let mut answer = onetdns_proto::Message::parse(&stripped).unwrap();
    answer.header.response = true;
    tsig::sign_response_message(&mut answer, key, onetdns_core::unix_now(), &tsig).unwrap();
    answer.try_encode().unwrap()
}

/// A reload can give a target a new key while a notification to it is out. The target takes no
/// copy signed with the old key, so the next goes out signed with the new one and its resends
/// start over. An answer is checked with the key its copy went out under.
#[test]
fn a_target_whose_key_changed_gets_the_notification_signed_with_its_new_key() {
    let origin = onetdns_proto::Name::from_str("rekey.test").unwrap();
    let job_key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: target("192.0.2.1:53").address,
    };
    let mut outstanding = OutstandingNotify::new(origin, 1, Instant::now());
    let first = outstanding.request(&keyed(&tsig_key(1))).unwrap().to_vec();
    outstanding.transmissions = 3;
    assert_eq!(
        outstanding.request(&keyed(&tsig_key(1))).unwrap(),
        first,
        "같은 키를 다시 읽었을 뿐인데 새로 서명했습니다"
    );
    assert_eq!(
        notify_ack(
            &signed_answer(&first, &tsig_key(1)),
            job_key.target,
            &job_key,
            &outstanding
        ),
        Some(NotifyAnswer::Acknowledged),
        "알림이 나간 키로 서명한 답을 받지 않았습니다"
    );

    let second = outstanding.request(&keyed(&tsig_key(2))).unwrap().to_vec();
    assert_eq!(
        outstanding.transmissions, 0,
        "새 키로 서명한 알림의 재전송 횟수를 이어서 셌습니다"
    );
    let answer = signed_answer(&second, &tsig_key(2));
    assert_eq!(
        notify_ack(&answer, job_key.target, &job_key, &outstanding),
        Some(NotifyAnswer::Acknowledged),
        "바뀐 키로 서명하지 않았습니다"
    );
}

/// RFC 1996 ends the notification at a target that answers it does not implement NOTIFY, with or
/// without the question. An unsigned answer does not end a signed notification.
#[test]
fn a_target_that_does_not_implement_notify_ends_the_notification() {
    let origin = onetdns_proto::Name::from_str("notimp.test").unwrap();
    let plain = target("192.0.2.1:53");
    let job_key = NotifyJobKey {
        origin: origin.canonical_key(),
        target: plain.address,
    };
    let answer = |to: &NotifyRuntimeTarget| {
        let mut outstanding = OutstandingNotify::new(origin.clone(), 1, Instant::now());
        outstanding.request(to).unwrap();
        let mut answer = onetdns_proto::Message::default();
        answer.header.id = outstanding.id;
        answer.header.response = true;
        answer.header.opcode = 4;
        answer.header.rcode = onetdns_proto::ResponseCode::NotImp.0;
        let wire = answer.try_encode().unwrap();
        notify_ack(&wire, plain.address, &job_key, &outstanding)
    };
    assert_eq!(answer(&plain), Some(NotifyAnswer::NotImplemented));
    assert_eq!(
        answer(&keyed(&tsig_key(1))),
        None,
        "서명하지 않은 답으로 서명한 알림을 끝냈습니다"
    );
}

/// A notification whose first try failed never went out, so it keeps its place until it leaves
/// and gives it back then: kept, the target's window would stay full.
#[test]
fn a_notification_whose_first_try_failed_keeps_its_place_until_it_leaves() {
    let near = target("192.0.2.1:53");
    let targets = [near.clone()];
    let initial = NotifyRetryPolicy::default().initial;
    let start = Instant::now();
    let mut outbox = Outbox::default();
    for zone in ["a.test", "b.test"] {
        queue_change(&mut outbox, zone, &near, 1, start);
    }
    let pass = |outbox: &mut Outbox, now, goes_out: bool| {
        let mut send = |_: &NotifyJobKey, job: &mut OutstandingNotify, timeout| {
            job.transmissions += 1;
            if goes_out {
                job.sent = Some(now);
            }
            Some(now + timeout)
        };
        outbox.send_due(now, initial, &mut send);
        outbox.admit(&targets, initial);
        outbox.send_due(now, initial, &mut send);
    };
    let first = start + NOTIFY_COALESCE_DELAY;
    pass(&mut outbox, first, false);
    let again = first + initial;
    pass(&mut outbox, again, true);
    assert_eq!(
        outbox.lanes[&near.address].window.in_flight(),
        1,
        "나가지 못했던 알림이 다시 보낼 때 자리를 내줬습니다"
    );
    let answered = again + Duration::from_millis(100);
    let a = NotifyJobKey {
        origin: origin("a.test"),
        target: near.address,
    };
    assert!(outbox.answer(&a, answered).is_some());
    let window = &outbox.lanes[&near.address].window;
    assert_eq!(
        (window.in_flight(), window.round_trip()),
        (0, Some(Duration::from_millis(100))),
        "처음 나간 알림의 답이 자리를 돌려주고 응답 시간을 재지 않았습니다"
    );
    pass(&mut outbox, answered, true);
    let b = NotifyJobKey {
        origin: origin("b.test"),
        target: near.address,
    };
    assert!(outbox.jobs[&b].sent.is_some());
}

/// A notification that cannot go out is tried on its timeout like one that went unanswered, and
/// once given up its place goes to the next. A failed try must not leave the queue with nothing
/// due.
#[test]
fn a_notification_that_cannot_go_out_is_given_up_and_the_next_goes_on() {
    // A broadcast address takes no datagram from a socket without SO_BROADCAST.
    let unreachable = target("255.255.255.255:53");
    let targets = [unreachable.clone()];
    let policy = NotifyRetryPolicy {
        initial: Duration::from_millis(20),
        retransmissions: 1,
    };
    let mut outbox = Outbox::default();
    let mut sockets = NotifySockets::default();
    for zone in ["a.test", "b.test"] {
        queue_change(&mut outbox, zone, &unreachable, 1, Instant::now());
    }
    for _ in 0..100 {
        notify_round(&mut outbox, &mut sockets, HashMap::new(), &targets, policy);
        if outbox.lanes.is_empty() {
            return;
        }
        let due = outbox
            .next_due()
            .expect("기다리는 알림이 남았는데 다시 깨어날 때가 없습니다");
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
    }
    panic!("보내지 못한 알림을 끝내 포기하지 않았습니다");
}
