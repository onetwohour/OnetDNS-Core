use super::*;
use onetdns_core::test_sockets::deadline_accept;

use crate::zones::secondary::testing::{admitted_xfr, axfr_fetch, axfr_test_server, zone_entry};

impl XfrBufferBudget {
    /// For tests.
    fn used(&self) -> usize {
        self.used.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[test]
fn axfr_slow_drip_cannot_extend_transfer_deadline() {
    let (address, server) = axfr_test_server(false, true);
    let origin = onetdns_proto::Name::from_str("example.test").unwrap();
    let started = std::time::Instant::now();
    assert!(axfr_fetch(address, &origin, Duration::from_millis(120)).is_err());
    assert!(started.elapsed() < Duration::from_millis(500));
    server.join().unwrap();
}

#[test]
/// Exactly the time earned by the bytes read at the minimum throughput.
fn xfr_progress_deadline_credits_only_received_bytes() {
    let started = std::time::Instant::now();
    let mut deadline = XfrProgressDeadline::new(started, Duration::from_millis(120));
    assert!(deadline.expired(started + Duration::from_millis(120)));

    deadline.record_response_bytes(SECONDARY_XFR_MIN_PROGRESS_BYTES_PER_SEC as usize);
    assert!(!deadline.expired(started + Duration::from_millis(1_119)));
    assert!(deadline.expired(started + Duration::from_millis(1_120)));
}

#[test]
fn forced_axfr_retry_ignores_the_ixfr_base_zone() {
    let current = onetdns_authority::parse_zone(
        "$ORIGIN ix-forced.test.\n@ IN SOA ns admin 40 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        "ix-forced.test",
    )
    .unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let entry = Arc::new(zone_entry("ix-forced.test", address));
    let job = |force_axfr| SecondaryRefreshJob {
        current_serial: Some(40),
        force_axfr,
        ..SecondaryRefreshJob::new(entry.clone(), true)
    };

    let mut admission = SecondaryXfrAdmission::default();
    admission
        .start(
            job(false),
            Some(41),
            Some(current.clone()),
            &Default::default(),
            Duration::from_millis(50),
        )
        .map_err(|error| error.1.clone())
        .unwrap();
    assert_eq!(
        admission.pending[0].query.questions[0].qtype,
        onetdns_proto::RecordType(251),
        "force_axfr가 없으면 IXFR로 묻는다"
    );
    assert!(admission.pending[0].current.is_some());

    let mut admission = SecondaryXfrAdmission::default();
    admission
        .start(
            job(true),
            Some(41),
            Some(current),
            &Default::default(),
            Duration::from_millis(50),
        )
        .map_err(|error| error.1.clone())
        .unwrap();
    assert_eq!(
        admission.pending[0].query.questions[0].qtype,
        onetdns_proto::RecordType(252),
        "force_axfr면 AXFR로 묻는다"
    );
    assert!(
        admission.pending[0].current.is_none(),
        "기준 영역을 버려야 응답 해석도 AXFR 경로로 간다"
    );
}

#[test]
fn a_connection_is_watched_for_its_next_step_until_its_deadline() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let job = SecondaryRefreshJob::new(Arc::new(zone_entry("watched.test", address)), true);
    let interests = |admission: &SecondaryXfrAdmission| -> Vec<Interest> {
        admission.watched().map(|(_, interest)| interest).collect()
    };
    let mut admission = SecondaryXfrAdmission::default();
    assert_eq!(admission.wake_at(), None);
    let started = Instant::now();
    admission
        .start(
            job,
            Some(1),
            None,
            &Default::default(),
            Duration::from_secs(30),
        )
        .map_err(|error| error.1.clone())
        .unwrap();
    assert_eq!(
        interests(&admission),
        [Interest::Write],
        "연결하는 동안에는 쓸 수 있게 되기를 기다립니다"
    );
    assert!(
        admission
            .wake_at()
            .is_some_and(|at| at >= started + Duration::from_secs(30)),
        "바이트가 오기 전에는 전체 시간 제한에 깨어납니다"
    );

    let _peer = deadline_accept(&listener);
    let limit = Instant::now() + Duration::from_secs(5);
    while interests(&admission) != [Interest::Read] {
        assert!(Instant::now() < limit, "질의를 보내지 못했습니다");
        let (ready, failed) = admission.poll();
        assert!(ready.is_empty() && failed.is_empty());
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        admission
            .wake_at()
            .is_some_and(|at| at < started + Duration::from_secs(30)),
        "질의를 보낸 뒤에는 바이트가 끊긴 연결을 끊는 시각에 깨어납니다"
    );
}

#[test]
fn xfr_response_buffer_budget_is_global_and_released_on_drop() {
    const CROWDED: &str = "Concurrent XFR response buffers reached the total memory limit";
    const TOO_LARGE: &str = "AXFR response exceeds the total size limit";
    let budget = Arc::new(XfrBufferBudget::new(64));
    let mut first = budget.reservation();
    let mut second = budget.reservation();
    first.try_grow(40).unwrap();
    assert_eq!(second.try_grow(25).unwrap_err(), CROWDED);
    second.try_grow(24).unwrap();
    assert_eq!(budget.used(), 64);

    drop(first);
    assert_eq!(budget.used(), 24);
    assert_eq!(second.try_grow(41).unwrap_err(), TOO_LARGE);
    second.try_grow(40).unwrap();
    assert_eq!(budget.used(), 64);
    drop(second);
    assert_eq!(budget.used(), 0);
}

#[test]
/// Header-only messages pass every check made before the closing SOA, so only the budget stops a
/// peer that keeps sending them. Their slots count as well, or such a peer would hold more than the
/// budget.
fn each_frame_is_charged_its_slot_as_well_as_its_message() {
    use std::io::{Read, Write};
    const FRAMES: usize = 64;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || -> std::io::Result<()> {
        let mut stream = deadline_accept(&listener);
        let mut length = [0u8; 2];
        stream.read_exact(&mut length)?;
        stream.read_exact(&mut vec![0u8; u16::from_be_bytes(length).into()])?;
        let frames: Vec<u8> = (0..FRAMES)
            .flat_map(|_| [0, 12].into_iter().chain([0; 12]))
            .collect();
        stream.write_all(&frames)
    });
    // Room for every message, but not for their slots as well.
    let admission = SecondaryXfrAdmission {
        budget: Arc::new(XfrBufferBudget::new(FRAMES * 12)),
        ..SecondaryXfrAdmission::default()
    };
    let Err(error) = admitted_xfr(
        admission,
        address,
        "frames.test",
        None,
        Duration::from_secs(5),
    ) else {
        panic!("닫는 SOA 없이 예산을 넘긴 전송을 받았습니다");
    };
    assert_eq!(error, "AXFR response exceeds the total size limit");
    peer.join().unwrap().unwrap();
}
