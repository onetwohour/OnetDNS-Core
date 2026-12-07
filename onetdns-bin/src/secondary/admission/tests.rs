use super::*;
use onetdns_core::unix_now;

use crate::secondary::testing::{axfr_fetch, axfr_test_server};
use crate::secondary::XferRole;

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
    let entry = XferEntry {
        origin: "ix-forced.test".to_string(),
        file: None,
        primary: address.ip(),
        port: address.port(),
        tsig_key: None,
        role: XferRole::Zone,
    };
    let job = |force_axfr| SecondaryRefreshJob {
        entry: entry.clone(),
        current_serial: Some(40),
        had_zone: true,
        last_ok: unix_now(),
        refresh: 300,
        retry: 60,
        expire: 86_400,
        priority: true,
        force_axfr,
    };

    let mut admission = SecondaryXfrAdmission::default();
    admission
        .start(
            job(false),
            41,
            Some(current.clone()),
            &[],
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
        .start(job(true), 41, Some(current), &[], Duration::from_millis(50))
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
fn xfr_response_buffer_budget_is_global_and_released_on_drop() {
    let budget = Arc::new(XfrBufferBudget::new(64));
    let mut first = budget.reservation();
    let mut second = budget.reservation();
    assert!(first.try_grow(40));
    assert!(!second.try_grow(25));
    assert!(second.try_grow(24));
    assert_eq!(budget.used(), 64);

    drop(first);
    assert_eq!(budget.used(), 24);
    assert!(second.try_grow(40));
    assert_eq!(budget.used(), 64);
    drop(second);
    assert_eq!(budget.used(), 0);
}
