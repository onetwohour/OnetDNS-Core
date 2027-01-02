use super::*;

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use onetdns_proto::{Message, Name, RecordType};

use crate::layers::testing::*;

fn layer(
    inner: Arc<impl Resolver>,
    records: &[onetdns_config::DynamicRecord],
) -> Result<Over<DynamicRecordLayer>, String> {
    let layer = DynamicRecordLayer::new(records, &HealthChecks::default())?;
    Ok(over(inner, layer))
}

fn dynrec(mode: &str, values: &[&str]) -> onetdns_config::DynamicRecord {
    onetdns_config::DynamicRecord {
        name: "dyn.test".into(),
        qtype: "A".into(),
        mode: mode.into(),
        values: values.iter().map(|s| s.to_string()).collect(),
        ttl: 30,
        ..Default::default()
    }
}

fn failover(count: u8, when_down: WhenDown) -> (Over<DynamicRecordLayer>, Arc<Mock>) {
    let values = (1..=count)
        .map(|last| format!("192.0.2.{last}"))
        .collect::<Vec<_>>();
    let record = onetdns_config::DynamicRecord {
        probe_port: 9,
        when_down,
        values,
        ..dynrec("failover", &[])
    };
    let mock = Mock::new(7, 0);
    let layer = layer(mock.clone(), &[record]).unwrap();
    (layer, mock)
}

fn probes(layer: &DynamicRecordLayer) -> &Arc<Probes> {
    match &layer.records.values().next().unwrap()[0].pick {
        Pick::Failover(probes) => probes,
        _ => panic!("탐침하는 failover 레코드가 아니다"),
    }
}

fn probed(layer: &DynamicRecordLayer, round: u64, results: &[bool]) {
    let probes = probes(layer);
    probes.round.store(round, Ordering::Relaxed);
    for (index, up) in results.iter().enumerate() {
        probes.record(index, *up, round);
    }
}

fn answered(layer: &Over<DynamicRecordLayer>) -> Vec<u8> {
    layer
        .resolve(&query("dyn.test", RecordType::A))
        .expect("답이 없다")
        .answers
        .iter()
        .map(|record| match record.rdata {
            RData::A(address) => address.octets()[3],
            _ => panic!("A 가 아닌 답"),
        })
        .collect()
}

#[test]
fn dynamic_random_picks_configured_value() {
    let mock = Mock::new(9, 0);
    let layer = layer(mock.clone(), &[dynrec("random", &["10.0.0.1", "10.0.0.2"])]).unwrap();
    let resp = layer.resolve(&query("dyn.test", RecordType::A)).unwrap();
    let ip = first_a(&resp);
    assert!(
        ip == Ipv4Addr::new(10, 0, 0, 1) || ip == Ipv4Addr::new(10, 0, 0, 2),
        "구성된 값 중 하나"
    );
    assert_eq!(
        mock.calls.load(Ordering::SeqCst),
        0,
        "동적 레코드가 가로채 inner 미호출"
    );
}

#[test]
fn dynamic_weighted_respects_weight_zero() {
    let mock = Mock::new(9, 0);

    let layer = layer(mock, &[dynrec("weighted", &["10.0.0.1|0", "10.0.0.2|10"])]).unwrap();
    for _ in 0..20 {
        let resp = layer.resolve(&query("dyn.test", RecordType::A)).unwrap();
        assert_eq!(first_a(&resp), Ipv4Addr::new(10, 0, 0, 2));
    }
}

#[test]
fn dynamic_round_robin_rotates() {
    let mock = Mock::new(9, 0);
    let layer = layer(mock, &[dynrec("round_robin", &["10.0.0.1", "10.0.0.2"])]).unwrap();
    let a = first_a(&layer.resolve(&query("dyn.test", RecordType::A)).unwrap());
    let b = first_a(&layer.resolve(&query("dyn.test", RecordType::A)).unwrap());
    let c = first_a(&layer.resolve(&query("dyn.test", RecordType::A)).unwrap());
    assert_ne!(a, b, "연속 호출은 회전");
    assert_eq!(a, c, "2개 값 → 한 바퀴 후 복귀");
}

#[test]
fn failover_without_probing_answers_every_value() {
    let layer = layer(
        Mock::new(9, 0),
        &[dynrec("failover", &["10.0.0.1", "10.0.0.2", "10.0.0.3"])],
    )
    .unwrap();
    let resp = layer.resolve(&query("dyn.test", RecordType::A)).unwrap();
    assert_eq!(resp.answers.len(), 3, "탐침이 없으면 모든 값을 답해야 한다");
}

fn probing(target: SocketAddr) -> Over<DynamicRecordLayer> {
    let record = onetdns_config::DynamicRecord {
        probe_port: target.port(),
        values: vec![target.ip().to_string()],
        ..dynrec("failover", &[])
    };
    layer(Mock::new(7, 0), &[record]).unwrap()
}

fn round(layer: &DynamicRecordLayer) -> Round {
    Round {
        probes: Arc::clone(probes(layer)),
        at: uptime_ns(),
    }
}

fn last(layer: &DynamicRecordLayer) -> u64 {
    probes(layer).addresses[0].last.load(Ordering::Relaxed)
}

fn first_result(layer: &Over<DynamicRecordLayer>) -> u64 {
    answered(layer);
    onetdns_core::test_time::wait_until("탐침 결과가 오지 않았다", || last(layer) != 0);
    last(layer)
}

#[test]
fn a_query_does_not_wait_for_its_probes() {
    let (layer, _) = failover(64, WhenDown::First);
    let started = Instant::now();
    let response = layer.resolve(&query("dyn.test", RecordType::A)).unwrap();
    assert!(started.elapsed() < PROBE_TIMEOUT, "질의가 탐침을 기다렸다");
    assert_eq!(first_a(&response), Ipv4Addr::new(192, 0, 2, 1));
}

#[test]
/// Linux refuses a TCP connect to a multicast address as it starts.
fn a_probe_finds_a_listening_port_up_and_the_rest_down() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap();
    let closed = onetdns_core::test_sockets::refusing_port();
    let multicast = SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), open.port()));
    assert_ne!(
        first_result(&probing(open)) & UP,
        0,
        "듣고 있는 포트를 죽었다고 봤다"
    );
    assert_eq!(
        first_result(&probing(closed.addr)) & UP,
        0,
        "닫힌 포트를 살았다고 봤다"
    );
    assert_eq!(
        first_result(&probing(multicast)) & UP,
        0,
        "연결할 수 없는 주소를 살았다고 봤다"
    );
}

#[cfg(unix)]
#[test]
fn a_probe_without_a_socket_is_skipped() {
    onetdns_core::test_process::run_alone("layers::dynamic_record::tests::skips_without_a_socket");
}

#[cfg(unix)]
#[test]
fn skips_without_a_socket() {
    if !onetdns_core::test_process::in_child() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let layer = probing(listener.local_addr().unwrap());
    let mut prober = Prober::new().unwrap();
    onetdns_core::test_sockets::lower_descriptor_limit();
    let held: Vec<_> = std::iter::from_fn(|| std::fs::File::open("/dev/null").ok()).collect();
    let refused = std::fs::File::open("/dev/null").unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(libc::EMFILE), "{refused}");
    prober.start(round(&layer), Instant::now());
    assert!(prober.connecting.is_empty());
    assert_eq!(
        last(&layer),
        0,
        "소켓이 모자라 탐침하지 못한 주소를 죽었다고 봤다"
    );
    drop(held);
    prober.start(round(&layer), Instant::now());
    assert_eq!(
        prober.connecting.len(),
        1,
        "서술자가 돌아온 뒤에도 탐침을 시작하지 않았다"
    );
}

#[test]
fn every_round_goes_to_one_thread() {
    let [first, second] = [(); 2].map(|()| Prober::running().unwrap());
    assert!(Arc::ptr_eq(&first, &second));
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn a_round_starts_while_another_still_connects() {
    let (silent, _held) = onetdns_core::test_sockets::silent_port();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (slow, quick) = (probing(silent), probing(listener.local_addr().unwrap()));
    let mut prober = Prober::new().unwrap();
    let now = Instant::now();
    prober.start(round(&slow), now);
    prober.rounds.post(round(&quick));
    let deadline = now + onetdns_core::test_time::WAIT;
    while last(&quick) == 0 {
        let left = onetdns_core::tcp::time_left(deadline).expect("새 탐침을 시작하지 않았다");
        let ready = onetdns_core::test_sockets::ready_within(&prober.poller, left);
        prober.turn(&ready, now);
    }
    assert_ne!(last(&quick) & UP, 0);
    assert_eq!(last(&slow), 0, "먼저 시작한 연결이 끝나기를 기다렸다");
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn an_address_that_does_not_answer_is_down_once_its_own_time_is_up() {
    let (silent, _held) = onetdns_core::test_sockets::silent_port();
    let (gone, layer) = (probing(silent), probing(silent));
    let mut prober = Prober::new().unwrap();
    let first = Instant::now();
    prober.start(round(&gone), first);
    assert!(prober.connecting.remove(0).is_some());
    let second = first + Duration::from_secs(1);
    prober.start(round(&layer), second);
    for (started, is_over) in [(first, false), (second, true)] {
        prober.turn(&[], started + PROBE_TIMEOUT);
        assert_eq!(last(&layer) != 0, is_over);
        assert_eq!(prober.connecting.is_empty(), is_over);
    }
    assert_eq!(last(&layer) & UP, 0);
}

#[test]
fn failover_answers_every_address_up_however_many_there_are() {
    let (layer, _) = failover(255, WhenDown::First);
    let start = uptime_ns();
    probed(&layer, start + 1, &[true; 255]);
    assert_eq!(answered(&layer), (1..=255).collect::<Vec<u8>>());
    let mut results = [false; 255];
    results[254] = true;
    probed(&layer, start + 2, &results);
    assert_eq!(answered(&layer), [255], "마지막 값만 살아 있다");
}

#[test]
fn addresses_not_probed_yet_count_as_up() {
    let (layer, _) = failover(3, WhenDown::ServFail);
    assert_eq!(answered(&layer), [1, 2, 3]);

    let (layer, _) = failover(3, WhenDown::ServFail);
    let now = uptime_ns();
    probes(&layer).round.store(now, Ordering::Relaxed);
    probes(&layer).record(0, false, now);
    assert_eq!(answered(&layer), [2, 3], "아직 탐침하지 않은 주소를 뺐다");
}

#[test]
fn a_chain_built_again_keeps_what_the_probes_found() {
    let record = |port| onetdns_config::DynamicRecord {
        probe_port: port,
        values: vec!["192.0.2.1".into(), "192.0.2.2".into()],
        ..dynrec("failover", &[])
    };
    let health = HealthChecks::default();
    let build = |port| {
        let layer = DynamicRecordLayer::new(&[record(port)], &health).unwrap();
        over(Mock::new(7, 0), layer)
    };
    let running = build(9);
    probed(&running, uptime_ns(), &[true, false]);

    let rebuilt = build(9);
    assert_eq!(
        answered(&rebuilt),
        [1],
        "다시 만든 체인이 내려간 주소를 답했다"
    );
    let moved = build(10);
    assert_eq!(answered(&moved), [1, 2], "다른 포트의 결과를 가져왔다");
}

#[test]
fn a_query_starts_a_round_only_once_the_last_is_old() {
    let now = uptime_ns();
    let recent = now - Duration::from_secs(1).as_nanos() as u64;
    let (layer, _) = failover(2, WhenDown::ServFail);
    probed(&layer, recent, &[true, false]);
    assert_eq!(answered(&layer), [1]);
    assert_eq!(
        probes(&layer).round.load(Ordering::Relaxed),
        recent,
        "회차를 또 시작했다"
    );

    let old = now - (PROBE_AFTER + Duration::from_secs(1)).as_nanos() as u64;
    let (layer, _) = failover(2, WhenDown::ServFail);
    probed(&layer, old, &[true, false]);
    assert_eq!(answered(&layer), [1], "지난 결과로 답해야 한다");
    assert!(
        probes(&layer).round.load(Ordering::Relaxed) > old,
        "새 회차를 시작하지 않았다"
    );
}

#[test]
fn a_result_from_an_older_round_does_not_replace_a_newer_one() {
    let (layer, _) = failover(1, WhenDown::NoData);
    let now = uptime_ns();
    probed(&layer, now + 2, &[false]);
    assert_eq!(probes(&layer).record(0, true, now + 1), None);
    assert!(
        answered(&layer).is_empty(),
        "지난 회차의 결과가 새 결과를 덮었다"
    );
}

#[test]
fn when_down_first_answers_the_first_address() {
    let (layer, mock) = failover(3, WhenDown::First);
    let start = uptime_ns();
    probed(&layer, start + 1, &[false, true, false]);
    assert_eq!(answered(&layer), [2]);
    probed(&layer, start + 2, &[false, false, false]);
    assert_eq!(answered(&layer), [1]);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn when_down_last_known_healthy_answers_what_the_last_round_with_any_up_found() {
    let (layer, _) = failover(3, WhenDown::LastKnownHealthy);
    let start = uptime_ns();
    probed(&layer, start + 1, &[false, false, false]);
    assert_eq!(
        answered(&layer),
        [1],
        "살아 있던 적이 없으면 첫 주소여야 한다"
    );
    probed(&layer, start + 2, &[false, true, true]);
    probed(&layer, start + 3, &[false, false, false]);
    assert_eq!(
        answered(&layer),
        [2, 3],
        "함께 살아 있던 주소를 모두 답해야 한다"
    );
    probed(&layer, start + 4, &[false, true, false]);
    probed(&layer, start + 5, &[false, false, false]);
    assert_eq!(answered(&layer), [2], "마지막으로 살아 있던 주소여야 한다");
}

#[test]
fn when_down_nodata_answers_no_address() {
    let (layer, mock) = failover(2, WhenDown::NoData);
    probed(&layer, uptime_ns(), &[false, false]);
    let resp = layer.resolve(&query("dyn.test", RecordType::A)).unwrap();
    assert!(resp.answers.is_empty(), "주소를 답했다");
    assert_eq!(resp.header.rcode, 0, "NOERROR 여야 한다");
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0, "inner 로 넘겼다");
}

#[test]
fn when_down_servfail_fails_the_query() {
    let (layer, mock) = failover(2, WhenDown::ServFail);
    probed(&layer, uptime_ns(), &[false, false]);
    assert!(matches!(
        layer.resolve_outcome(&query("dyn.test", RecordType::A)),
        ResolveOutcome::Failure(ResolveFailure::Permanent(None))
    ));
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0, "inner 로 넘겼다");
}

#[test]
fn dynamic_passthrough_for_other_names() {
    let mock = Mock::new(7, 0);
    let layer = layer(mock.clone(), &[dynrec("random", &["10.0.0.1"])]).unwrap();
    let resp = layer.resolve(&query("other.test", RecordType::A)).unwrap();
    assert_eq!(first_a(&resp), Ipv4Addr::new(7, 7, 7, 7), "inner로 통과");
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn dynamic_record_key_preserves_raw_name_octets() {
    let mock = Mock::new(7, 0);
    let mut record = dynrec("random", &["10.0.0.1"]);
    record.name = "�".into();
    let layer = layer(mock.clone(), &[record]).unwrap();

    let configured = Message::query(1, Name::from_str("�").unwrap(), RecordType::A);
    assert_eq!(
        first_a(&layer.resolve(&configured).unwrap()),
        Ipv4Addr::new(10, 0, 0, 1)
    );

    let raw = Message::query(
        2,
        Name::from_labels(vec![vec![0xff]]).unwrap(),
        RecordType::A,
    );
    assert_eq!(
        first_a(&layer.resolve(&raw).unwrap()),
        Ipv4Addr::new(7, 7, 7, 7),
        "invalid UTF-8 wire label must not collide with configured U+FFFD"
    );
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn invalid_dynamic_record_cannot_disappear_silently() {
    let mut record = dynrec("random", &["10.0.0.1"]);
    record.name = "bad..name".to_string();
    assert!(layer(Mock::new(7, 0), &[record]).is_err());
}
