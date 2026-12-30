use std::sync::Arc;

use super::*;
use crate::zones::secondary::testing::{answer_soa, soa_query, soa_test_server, zone_entry};

impl SecondarySoaProber {
    /// Queries out and zones waiting their turn.
    pub(crate) fn len(&self) -> usize {
        let waiting: usize = self
            .queries
            .primaries
            .values()
            .map(|primary| primary.priority.len() + primary.background.len())
            .sum();
        self.queries.pending.len() + waiting
    }

    /// Queries out to `primary`, without the zones waiting their turn.
    pub(crate) fn in_flight(&self, primary: SocketAddr) -> usize {
        self.queries
            .pending
            .keys()
            .filter(|key| key.source == primary)
            .count()
    }
}

/// Uses the real serial prober.
fn probe_soa_serial(
    address: std::net::SocketAddr,
    origin: &str,
    key: Option<onetdns_dnssec::tsig::TsigKey>,
) -> Result<Option<u32>, String> {
    let entry = XferEntry {
        tsig_key: key.as_ref().map(|key| key.name.to_ascii_lower().into()),
        ..zone_entry(origin, address)
    };
    let keys: crate::zones::tsig::TsigKeys = key.into_iter().collect();
    let mut prober =
        SecondarySoaProber::new(std::slice::from_ref(&entry), Duration::from_secs(1)).unwrap();
    prober.start(SecondaryRefreshJob::new(Arc::new(entry), true));
    next_result(&mut prober, &keys, 1).result
}

/// The prober's next finished query.
fn next_result(
    prober: &mut SecondarySoaProber,
    keys: &crate::zones::tsig::TsigKeys,
    zones: usize,
) -> SecondarySoaProbeResult {
    let limit = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let mut finished = prober.poll(keys, |_| zones);
        if !finished.is_empty() {
            assert_eq!(finished.len(), 1, "질의가 한 번에 하나씩 끝나야 합니다");
            return finished.remove(0);
        }
        assert!(
            std::time::Instant::now() < limit,
            "시리얼 확인이 끝나지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The zone a query that reached `primary` asks about.
fn asked(primary: &std::net::UdpSocket) -> String {
    soa_query(primary).0.questions[0].name.to_ascii_lower()
}

fn job(origin: &str, primary: std::net::SocketAddr, notified: bool) -> SecondaryRefreshJob {
    SecondaryRefreshJob::new(Arc::new(zone_entry(origin, primary)), notified)
}

#[test]
fn queries_wait_for_room_at_their_own_primary_and_notified_zones_go_first() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let quiet = silent.local_addr().unwrap();
    let (answering, server) = soa_test_server(1, Duration::ZERO, None);
    let mut prober = SecondarySoaProber::new(
        &[zone_entry("first.test", quiet)],
        Duration::from_millis(300),
    )
    .unwrap();
    prober.start(job("first.test", quiet, false));
    prober.start(job("second.test", quiet, false));
    prober.start(job("notified.test", quiet, true));
    prober.start(job("elsewhere.test", answering, false));

    let answered = next_result(&mut prober, &Default::default(), 4);
    assert_eq!(
        (answered.job.entry.name.to_ascii_lower(), answered.result),
        ("elsewhere.test".to_string(), Ok(Some(1))),
        "답하지 않는 프라이머리에 줄 선 영역이 다른 프라이머리의 영역을 막지 않습니다"
    );
    server.join().unwrap();
    assert_eq!(
        asked(&silent),
        "notified.test",
        "NOTIFY 를 받은 영역이 먼저 나갑니다"
    );
    assert_eq!(
        (prober.queries.pending.len(), prober.len()),
        (1, 3),
        "첫 답이 오기 전에는 프라이머리마다 하나씩만 보냅니다"
    );

    let timed_out = next_result(&mut prober, &Default::default(), 4);
    assert_eq!(timed_out.job.entry.name.to_ascii_lower(), "notified.test");
    assert!(timed_out.result.is_err());
    assert_eq!(
        asked(&silent),
        "first.test",
        "앞선 질의가 시간 제한으로 끝나면 같은 차선에서 먼저 온 영역이 나갑니다"
    );
    assert_eq!(
        prober.in_flight(quiet),
        1,
        "시간 제한으로 끝난 질의는 응답 시간에 넣지 않으므로 창을 넓히지 않습니다"
    );
}

/// Polls `prober` when it next has work no answer brings, or at `until` if that comes first.
fn poll_when_due(prober: &mut SecondarySoaProber, until: Instant) -> Vec<SecondarySoaProbeResult> {
    let due = prober
        .wake_at()
        .expect("질의가 나가 있어야 합니다")
        .min(until);
    std::thread::sleep(due.saturating_duration_since(Instant::now()));
    prober.poll(&Default::default(), |_| 2)
}

/// A query unanswered within its primary's timeout goes out again as it was, and gives its place to
/// the next zone. The answer to a resent query ends its check but, since it could be to either copy,
/// does not time the round trip (Karn's rule); the answer to one sent once does.
#[test]
fn an_unanswered_query_is_resent_as_it_was_and_hands_its_place_on() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let quiet = silent.local_addr().unwrap();
    let mut prober =
        SecondarySoaProber::new(&[zone_entry("lost.test", quiet)], Duration::from_secs(60))
            .unwrap();
    prober.start(job("lost.test", quiet, false));
    prober.start(job("next.test", quiet, false));
    let sent = Instant::now();
    assert!(prober.poll(&Default::default(), |_| 2).is_empty());
    let mut wire = [0u8; 512];
    let (length, _) = silent.recv_from(&mut wire).unwrap();
    let first = wire[..length].to_vec();

    assert!(poll_when_due(&mut prober, sent + Duration::from_secs(3)).is_empty());
    assert!(
        sent.elapsed() >= INITIAL_TIMEOUT,
        "처음 재전송 시간이 지나기 전에 다시 보냈습니다"
    );
    let resent = prober
        .queries
        .pending
        .values()
        .find(|probe| probe.job.entry.name.to_ascii_lower() == "lost.test");
    assert_eq!(
        (
            prober.queries.primaries[&quiet]
                .window
                .timeout(INITIAL_TIMEOUT),
            resent.is_some_and(|probe| probe.resent && probe.sent >= sent + INITIAL_TIMEOUT),
        ),
        (INITIAL_TIMEOUT * 2, true),
        "재전송 시간을 답 없이 다 기다린 질의는 그 시간을 두 배로 늘리고, 다시 보낸 때부터 다시 기다려야 합니다"
    );
    assert_eq!(
        prober.queries.primaries[&quiet].window.limit(),
        Some(1),
        "다시 보내야 했던 질의는 창을 그때 나가 있던 수의 절반으로 줄여야 합니다"
    );
    let (length, _) = silent.recv_from(&mut wire).unwrap();
    assert_eq!(
        wire[..length],
        first[..],
        "다시 보내는 질의는 처음 보낸 그대로여야 합니다"
    );
    let (next, peer) = soa_query(&silent);
    assert_eq!(
        next.questions[0].name.to_ascii_lower(),
        "next.test",
        "다시 보낸 질의가 비운 자리로 다음 영역을 같은 회차에 보내야 합니다"
    );

    let lost = onetdns_proto::Message::parse(&first).unwrap();
    answer_soa(&silent, lost, peer);
    let answered = next_result(&mut prober, &Default::default(), 2);
    let window = &prober.queries.primaries[&quiet].window;
    assert_eq!(
        (
            answered.job.entry.name.to_ascii_lower(),
            answered.result,
            window.round_trip()
        ),
        ("lost.test".to_string(), Ok(Some(1)), None),
        "다시 보낸 질의의 답은 확인을 끝내지만 응답 시간을 재면 안 됩니다"
    );
    answer_soa(&silent, next, peer);
    assert_eq!(
        next_result(&mut prober, &Default::default(), 2).result,
        Ok(Some(1))
    );
    assert!(
        prober.queries.primaries[&quiet]
            .window
            .round_trip()
            .is_some(),
        "한 번 보낸 질의의 답은 응답 시간을 재야 합니다"
    );
}

/// A query whose deadline comes before its first resend was lost all the same.
#[test]
fn a_query_failing_before_its_first_resend_still_shrinks_the_window() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let quiet = silent.local_addr().unwrap();
    let mut prober =
        SecondarySoaProber::new(&[zone_entry("gone.test", quiet)], INITIAL_TIMEOUT / 5).unwrap();
    prober.start(job("gone.test", quiet, false));
    let until = Instant::now() + INITIAL_TIMEOUT;
    let mut finished = prober.poll(&Default::default(), |_| 1);
    while finished.is_empty() && Instant::now() < until {
        finished = poll_when_due(&mut prober, until);
    }
    assert_eq!(finished.len(), 1, "마감 시각에 실패로 끝나야 합니다");
    assert_eq!(
        prober.queries.primaries[&quiet].window.limit(),
        Some(1),
        "답 없이 끝난 질의는 다시 보내지 않았어도 창을 줄여야 합니다"
    );
}

/// An unanswered query goes out again each time its timeout passes, the timeout doubling each
/// time, until its check fails at its deadline: from the 1s initial timeout, at 0, 1 and 3s within
/// a 4s deadline.
#[test]
fn an_unanswered_query_is_resent_on_a_doubling_timeout_until_its_deadline() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let quiet = silent.local_addr().unwrap();
    let deadline = INITIAL_TIMEOUT * 4;
    let mut prober = SecondarySoaProber::new(&[zone_entry("gone.test", quiet)], deadline).unwrap();
    prober.start(job("gone.test", quiet, false));
    let sent = Instant::now();
    let mut finished = prober.poll(&Default::default(), |_| 1);
    let limit = sent + Duration::from_secs(6);
    while finished.is_empty() && Instant::now() < limit {
        finished = poll_when_due(&mut prober, limit);
    }
    assert!(
        sent.elapsed() >= deadline,
        "마감 시각 전에 실패로 끝났습니다"
    );
    assert_eq!(
        finished
            .into_iter()
            .map(|probe| probe.result)
            .collect::<Vec<_>>(),
        [Err("SOA query timed out".to_string())]
    );
    let ids: Vec<u16> = (0..3).map(|_| soa_query(&silent).0.header.id).collect();
    assert_eq!(ids, [ids[0]; 3], "다시 보내는 질의는 같은 ID 여야 합니다");
    silent.set_nonblocking(true).unwrap();
    assert!(
        silent.recv_from(&mut [0u8; 512]).is_err(),
        "재전송 시간을 두 배씩 늘려, 마감 전에 두 번만 다시 보내야 합니다"
    );
    assert_eq!(prober.len(), 0, "실패한 질의는 남지 않아야 합니다");
}

#[test]
fn a_query_that_cannot_be_sent_fails_at_once_and_takes_no_place() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let quiet = silent.local_addr().unwrap();
    let unsigned = XferEntry {
        tsig_key: Some("missing.key".into()),
        ..zone_entry("unsigned.test", quiet)
    };
    let mut prober =
        SecondarySoaProber::new(std::slice::from_ref(&unsigned), Duration::from_secs(60)).unwrap();
    prober.start(SecondaryRefreshJob::new(Arc::new(unsigned), false));
    prober.start(job("next.test", quiet, false));
    prober.start(job(
        "no-ipv6.test",
        ([0, 0, 0, 0, 0, 0, 0, 1], 9).into(),
        false,
    ));

    let mut failed: Vec<_> = prober
        .poll(&Default::default(), |_| 2)
        .into_iter()
        .map(|probe| (probe.job.entry.name.to_ascii_lower(), probe.result.is_err()))
        .collect();
    failed.sort();
    assert_eq!(
        failed,
        ["no-ipv6.test", "unsigned.test"].map(|name| (name.to_string(), true)),
        "보낼 수 없는 질의는 사라지지 않고 곧바로 실패로 돌아옵니다"
    );
    assert_eq!(
        asked(&silent),
        "next.test",
        "보내지 못한 질의는 창의 자리를 차지하지 않습니다"
    );
    prober.retain(|_| false);
    assert_eq!(
        prober.queries.share.held(),
        0,
        "보내지 못했거나 빠진 질의의 몫이 남았습니다"
    );
}

#[test]
fn each_answer_opens_the_window_by_one() {
    let (primary, server) = soa_test_server(5, Duration::ZERO, None);
    let mut prober =
        SecondarySoaProber::new(&[zone_entry("z0.test", primary)], Duration::from_secs(3)).unwrap();
    for index in 0..5 {
        prober.start(job(&format!("z{index}.test"), primary, false));
    }
    let first = next_result(&mut prober, &Default::default(), usize::MAX);
    assert_eq!(first.result, Ok(Some(1)));
    assert_eq!(
        prober.queries.pending.len(),
        2,
        "창이 모든 영역을 담을 만큼 커도, 첫 답 뒤에는 그 자리와 하나를 더해 둘만 보냅니다"
    );
    let mut rest = Vec::new();
    let limit = std::time::Instant::now() + Duration::from_secs(3);
    while rest.len() < 4 {
        assert!(
            std::time::Instant::now() < limit,
            "시리얼 확인이 끝나지 않았습니다"
        );
        rest.extend(prober.poll(&Default::default(), |_| usize::MAX));
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(rest.iter().all(|probe| probe.result == Ok(Some(1))));
    assert_eq!(
        prober.wake_at(),
        None,
        "답을 받은 질의는 마감 시각 목록에서도 빠져야 합니다"
    );
    server.join().unwrap();
}

#[test]
fn zones_dropped_while_asked_or_waiting_give_back_their_place() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let quiet = silent.local_addr().unwrap();
    let mut prober =
        SecondarySoaProber::new(&[zone_entry("asked.test", quiet)], Duration::from_secs(60))
            .unwrap();
    prober.start(job("asked.test", quiet, false));
    prober.start(job("waiting.test", quiet, false));
    assert!(prober.poll(&Default::default(), |_| 2).is_empty());
    assert_eq!(asked(&silent), "asked.test");

    prober.retain(|_| false);
    assert_eq!(
        prober.len(),
        0,
        "빠진 영역은 질의와 대기열에서 모두 빠집니다"
    );
    prober.start(job("next.test", quiet, false));
    assert!(prober.poll(&Default::default(), |_| 1).is_empty());
    assert_eq!(
        asked(&silent),
        "next.test",
        "빠진 영역의 질의가 차지하던 자리는 바로 다음 영역이 씁니다"
    );
}

#[test]
fn the_prober_asks_to_be_woken_only_for_work_it_has() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let quiet = silent.local_addr().unwrap();
    let mut prober =
        SecondarySoaProber::new(&[zone_entry("a.test", quiet)], Duration::from_secs(60)).unwrap();
    assert_eq!(
        (prober.sockets().count(), prober.wake_at()),
        (0, None),
        "할 일이 없으면 지켜볼 소켓도 깨울 시각도 없어야 합니다"
    );

    prober.start(job("a.test", quiet, false));
    prober.start(job("b.test", quiet, false));
    assert!(
        prober.wake_at().is_some_and(|at| at <= Instant::now()),
        "줄 선 영역이 있으면 바로 깨어나야 합니다"
    );
    let sent = Instant::now();
    assert!(prober.poll(&Default::default(), |_| 2).is_empty());
    assert_eq!(
        prober.sockets().count(),
        1,
        "질의가 나가 있으면 답이 올 소켓을 지켜봐야 합니다"
    );
    assert!(
        prober
            .wake_at()
            .is_some_and(|at| at >= sent + INITIAL_TIMEOUT && at < sent + Duration::from_secs(60)),
        "보낸 뒤에는 답을 기다리다 다시 보낼 때 깨어나야 합니다"
    );

    prober.retain(|job| job.entry.name.to_ascii_lower() == "b.test");
    assert!(
        prober.wake_at().is_some_and(|at| at <= Instant::now()),
        "빠진 질의가 비운 자리는 바로 깨어나서 써야 합니다"
    );
    assert!(prober.poll(&Default::default(), |_| 2).is_empty());
    assert_eq!(asked(&silent), "a.test");
    assert_eq!(asked(&silent), "b.test");

    prober.retain(|_| false);
    assert!(prober.poll(&Default::default(), |_| 2).is_empty());
    assert_eq!(
        (prober.sockets().count(), prober.wake_at()),
        (0, None),
        "질의가 모두 빠지면 다시 아무것도 기다리지 않아야 합니다"
    );
}

#[test]
fn secondary_soa_probe_requires_authority_and_verifies_tsig() {
    use onetdns_dnssec::tsig;
    use onetdns_proto::{DnsClass, Message, RData, Record, RecordType, Soa};

    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let key = tsig::TsigKey::new(
        onetdns_proto::Name::from_str("secondary-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let server_key = key.clone();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        let (stripped, request_mac) =
            tsig::verify_wire(&wire[..length], &server_key, unix_now(), None).unwrap();
        let request = Message::parse(&stripped).unwrap();
        let origin = request.questions[0].name.clone();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.questions = request.questions;
        response.answers.push(Record {
            name: origin.clone(),
            rtype: RecordType::SOA,
            class: DnsClass::IN,
            ttl: 300,
            rdata: RData::soa(Soa {
                mname: onetdns_proto::Name::from_str("ns.probe.test").unwrap(),
                rname: onetdns_proto::Name::from_str("admin.probe.test").unwrap(),
                serial: 42,
                refresh: 300,
                retry: 60,
                expire: 86400,
                minimum: 60,
            }),
        });
        tsig::sign_message(&mut response, &server_key, unix_now(), Some(&request_mac)).unwrap();
        socket
            .send_to(&response.try_encode().unwrap(), peer)
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    assert_eq!(
        probe_soa_serial(address, "probe.test", Some(key.clone())).unwrap(),
        Some(42)
    );
    server.join().unwrap();

    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        let request = Message::parse(&wire[..length]).unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.questions = request.questions;
        socket
            .send_to(&response.try_encode().unwrap(), peer)
            .unwrap();
    });
    assert!(probe_soa_serial(address, "probe.test", None).is_err());
    server.join().unwrap();
}

#[test]
/// A serial that did not fit is left to the transfer, which asks over TCP.
fn a_truncated_answer_gives_no_serial() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        let mut response = onetdns_proto::Message::parse(&wire[..length]).unwrap();
        response.header.response = true;
        response.header.authoritative = true;
        response.header.truncated = true;
        socket
            .send_to(&response.try_encode().unwrap(), peer)
            .unwrap();
    });
    assert_eq!(probe_soa_serial(address, "cut.test", None), Ok(None));
    server.join().unwrap();
}

/// One probe against a primary that answers the query wire with whatever `respond` makes of it.
fn probe_signed(
    key: onetdns_dnssec::tsig::TsigKey,
    respond: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
) -> Result<Option<u32>, String> {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let primary = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        socket.send_to(&respond(&wire[..length]), peer).unwrap();
    });
    let result = probe_soa_serial(address, "clock.test", Some(key));
    primary.join().unwrap();
    result
}

/// The query with its TSIG removed, turned into a response.
fn reply_to(wire: &[u8]) -> onetdns_proto::Message {
    let mut response = onetdns_proto::Message::parse(wire).unwrap();
    response.additionals.clear();
    response.header.response = true;
    response
}

/// Otherwise the probe waits out its timeout and the log says only that.
#[test]
fn a_primary_with_a_skewed_clock_fails_the_probe_with_its_time() {
    use onetdns_dnssec::tsig::{self, TsigKey, WireVerification};

    let key = TsigKey::new(
        onetdns_proto::Name::from_str("clock-key").unwrap(),
        vec![9; 32],
    )
    .unwrap();
    // The primary takes the query but signs its answer 400 seconds ahead of us.
    let primary_key = key.clone();
    let ahead = probe_signed(key.clone(), move |wire| {
        let WireVerification::Valid { tsig, .. } =
            tsig::verify_wire_detailed(wire, &primary_key, unix_now(), None).unwrap()
        else {
            panic!("요청 시각은 유효합니다");
        };
        let mut response = reply_to(wire);
        response.header.authoritative = true;
        tsig::sign_response_message(&mut response, &primary_key, unix_now() + 400, &tsig).unwrap();
        response.try_encode().unwrap()
    });
    // The primary runs 400 seconds behind, so it refuses the query and sends its time.
    let primary_key = key.clone();
    let behind = probe_signed(key, move |wire| {
        let primary_now = unix_now() - 400;
        let WireVerification::BadTime { tsig, .. } =
            tsig::verify_wire_detailed(wire, &primary_key, primary_now, None).unwrap()
        else {
            panic!("프라이머리 시계로는 요청 시각이 창 밖입니다");
        };
        let mut response = reply_to(wire);
        response.header.rcode = 9;
        tsig::sign_badtime_response(&mut response, &primary_key, &tsig, primary_now).unwrap();
        response.try_encode().unwrap()
    });
    for (result, direction) in [(ahead, "ahead of ours"), (behind, "behind ours")] {
        let error = result.unwrap_err();
        assert!(
            error.starts_with("TSIG time check failed: the peer's clock reads ")
                && error.ends_with(direction),
            "{error}"
        );
    }
}

#[test]
/// Otherwise a serial injected by someone else would be trusted.
fn multiplexed_soa_probe_ignores_same_id_wrong_question() {
    use onetdns_proto::{DnsClass, Message, RData, Record, RecordType, Soa};

    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        let request = Message::parse(&wire[..length]).unwrap();
        let answer = |origin: onetdns_proto::Name| {
            Record::new(
                origin,
                300,
                RData::soa(Soa {
                    mname: onetdns_proto::Name::from_str("ns.secondary.test").unwrap(),
                    rname: onetdns_proto::Name::from_str("admin.secondary.test").unwrap(),
                    serial: 42,
                    refresh: 300,
                    retry: 60,
                    expire: 86_400,
                    minimum: 60,
                }),
            )
        };
        let mut wrong = Message::default();
        wrong.header.id = request.header.id;
        wrong.header.response = true;
        wrong.header.authoritative = true;
        let wrong_name = onetdns_proto::Name::from_str("wrong.secondary.test").unwrap();
        wrong.questions.push(onetdns_proto::Question {
            name: wrong_name.clone(),
            qtype: RecordType::SOA,
            qclass: DnsClass::IN,
        });
        wrong.answers.push(answer(wrong_name));
        socket.send_to(&wrong.try_encode().unwrap(), peer).unwrap();

        let origin = request.questions[0].name.clone();
        let mut correct = Message::default();
        correct.header.id = request.header.id;
        correct.header.response = true;
        correct.header.authoritative = true;
        correct.questions = request.questions;
        correct.answers.push(answer(origin));
        socket
            .send_to(&correct.try_encode().unwrap(), peer)
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    let entry = zone_entry("probe.secondary.test", address);
    let mut prober =
        SecondarySoaProber::new(std::slice::from_ref(&entry), Duration::from_secs(1)).unwrap();
    prober.start(SecondaryRefreshJob::new(Arc::new(entry), true));
    assert_eq!(
        next_result(&mut prober, &Default::default(), 1).result,
        Ok(Some(42))
    );
    assert_eq!(prober.len(), 0);
    server.join().unwrap();
}
