use super::*;
use crate::generation::testing::QueryHandler;
use onetdns_core::test_alloc;
use onetdns_core::test_sockets::udp_server;
use onetdns_forward::{ForwardError, Upstream};
use onetdns_proto::Writer;
use onetdns_runtime::{Asker, LaneDisposition, LaneSink, Now, Tag, SERVER_UDP_MAX};

const CLIENT: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)), 5353);

/// A doubling buffer grows on at most log2(RUN) + 1 queries, so the fewest is the cost.
const RUN: usize = 64;

const FORWARDED_MISS: usize = 10;

struct Sent(usize);

impl LaneSink for Sent {
    fn answer(&mut self, _: &Asker, _: &mut Vec<u8>) {
        self.0 += 1;
    }
}

#[test]
fn each_answer_path_allocates_as_often_as_pinned() {
    let open = handler("");
    let structured = handler("block_aaaa = true\n");
    let counts = [
        ("wire hit", fewest(open.server(), &same("hit.test"))),
        ("wire block", fewest(open.server(), &same("blocked.test"))),
        ("forward miss", fewest(open.server(), &fresh("miss-"))),
        (
            "structured hit",
            fewest(structured.server(), &same("hit.test")),
        ),
    ];
    assert!(
        on_wire(open.server(), "hit.test"),
        "기본 설정의 적중은 wire 레인이 답해야 합니다"
    );
    assert!(
        !on_wire(structured.server(), "hit.test"),
        "block_aaaa 가 wire 레인을 닫아야 구조화 적중을 잽니다"
    );
    assert_eq!(
        counts,
        [
            ("wire hit", 0),
            ("wire block", 0),
            ("forward miss", 10),
            ("structured hit", 4),
        ],
        "늘었으면 새 할당을 없애고, 줄었으면 고정값을 낮춥니다"
    );
}

#[test]
fn a_signed_answer_of_a_zone_allocates_nothing() {
    use super::zones::wire::{asking, serving, zone};

    let signed = zone("nsec.test", Some(onetdns_dnssec::sign::DenialMode::Nsec));
    let server = serving(&[signed], vec![], false);
    for name in ["alias.nsec.test", "nx.nsec.test"] {
        let request = asking(name, RecordType::A, Some((1232, true)));
        let packet = request.try_encode().unwrap();
        assert_eq!(fewest(&server, &vec![packet; RUN]), 0, "{name}");
    }
}

#[test]
fn a_miss_allocates_as_often_as_pinned() {
    let lane = |parity| {
        let (server, _stats) = parity_server_recording(spawn_parity_authority(), parity);
        fewest(&server, &fresh("l"))
    };
    assert_eq!(
        [
            ("recursion", lane(Parity::Recurse)),
            ("forwarding", lane(Parity::Forward)),
        ],
        [("recursion", 14), ("forwarding", FORWARDED_MISS as u64)],
        "늘었으면 새 할당을 없애고, 줄었으면 고정값을 낮춥니다"
    );
}

#[test]
fn a_busy_lane_reuses_what_held_its_queries() {
    const WAITING: usize = 64;
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let address = upstream.local_addr().unwrap();
    let (server, _stats) = parity_server_recording(address, Parity::Forward);
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = server.lane(&poller);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut ready = Vec::new();
    let mut round = |round: usize| {
        let mut sent = Sent(0);
        let packets: Vec<_> = (0..WAITING)
            .map(|i| crate::testing::query(7, &format!("r{round}n{i:02}")))
            .collect();
        let before = test_alloc::allocations();
        for packet in &packets {
            let (ctx, now) = (udp_ctx(packet), Now::read());
            writer.clear();
            lane.submit(packet, &ctx, Tag::default(), now.instant, now, &mut writer);
        }
        let mut allocations = test_alloc::allocations() - before;
        for _ in 0..WAITING {
            let mut packet = [0; 512];
            let (len, from) = upstream.recv_from(&mut packet).expect("레인이 보낸 질의");
            let request = Message::parse(&packet[..len]).unwrap();
            let rdata = ApRData::A(Ipv4Addr::new(192, 0, 2, 1));
            let answer = crate::testing::answer_for(&request, rdata);
            let answer = answer.try_encode().unwrap();
            upstream.send_to(&answer, from).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while sent.0 < WAITING && Instant::now() < deadline {
            poller
                .wait(&mut ready, Some(Duration::from_secs(1)))
                .unwrap();
            let before = test_alloc::allocations();
            lane.advance(&ready, Instant::now(), &mut writer, &mut sent);
            allocations += test_alloc::allocations() - before;
        }
        assert_eq!(sent.0, WAITING);
        allocations
    };
    let fewest = (0..8).map(&mut round).min().unwrap();
    assert!(
        fewest <= (WAITING * FORWARDED_MISS + WAITING / 2) as u64,
        "질의 {WAITING}개를 함께 처리할 때 {fewest}번 할당합니다"
    );
}

fn sealing_to_the_silent() -> Arc<Forwarder> {
    let provider = onetdns_dnscrypt::Provider::generate("2.dnscrypt-cert.test", 86_400);
    let key = provider.provider_public_key();
    let certified = udp_server(([127, 0, 0, 1], 0), move |request| {
        let answer = provider.cert_txt_response(&request.try_encode().ok()?)?;
        Message::parse(&answer).ok()
    });
    let upstream = Upstream::dnscrypt(certified, "2.dnscrypt-cert.test", key, None);
    let forwarder = Forwarder::with_upstreams(vec![upstream], Duration::from_millis(800));
    let forwarder = Arc::new(forwarder);
    assert_eq!(
        forwarder.resolve(&q("first")).err(),
        Some(ForwardError::Timeout)
    );
    forwarder
}

#[test]
fn a_query_that_waits_takes_no_more_than_its_room() {
    use onetdns_core::upstream::EXCHANGE_BYTES;

    // What Linux keeps for the socket.
    const KERNEL: usize = 3 << 10;
    // As many as fill the room before it doubles.
    const WAITING: usize = 512;
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let name = ["a".repeat(63), "b".repeat(63), "c".repeat(63)].join(".");
    let upstream = silent.local_addr().unwrap();
    let sealed = server_over("", Base::Forward(sealing_to_the_silent()));
    for (what, server) in [
        ("recurse", parity_server_with(upstream, Parity::Recurse)),
        ("forward", parity_server_with(upstream, Parity::Forward)),
        ("dnscrypt", sealed),
    ] {
        let (recorder, _stats) = querylog_recorder();
        let server = server.with_recorder(Some(recorder));
        let poller = onetdns_core::poll::Poller::new().unwrap();
        let mut lane = server.lane(&poller);
        let mut writer = Writer::with_limit(SERVER_UDP_MAX);
        let kept = test_alloc::kept(|| {
            for i in 0..WAITING {
                let packet = crate::testing::query(7, &format!("q{i:04}.{name}"));
                let (ctx, now) = (udp_ctx(&packet), Now::read());
                let tag = Tag::default();
                let submitted = lane.submit(&packet, &ctx, tag, now.instant, now, &mut writer);
                assert_eq!(submitted, LaneDisposition::Submitted);
            }
        });
        let each = kept / WAITING;
        assert!(
            each <= EXCHANGE_BYTES - KERNEL,
            "질의 하나가 {each}바이트를 쥡니다: {what}"
        );
    }
}

fn handler(extra: &str) -> QueryHandler {
    let upstream = crate::testing::upstream_answering(Ipv4Addr::new(192, 0, 2, 1));
    let text = format!(
        "listen = [\"127.0.0.1:1\"]\n\
         upstream_urls = [\"udp://{upstream}\"]\n\
         release_check = false\n\
         control_listen = \"127.0.0.1:2\"\n\
         block_rules = [\"||blocked.test^\"]\n\
         {extra}"
    );
    QueryHandler::build(onetdns_config::Config::from_toml_str(&text).unwrap())
}

fn same(name: &str) -> Vec<Vec<u8>> {
    (0..RUN).map(|_| crate::testing::query(7, name)).collect()
}

fn fresh(prefix: &str) -> Vec<Vec<u8>> {
    (0..RUN)
        .map(|i| crate::testing::query(7, &format!("{prefix}{i:04}")))
        .collect()
}

fn fewest(server: &NativeServer, packets: &[Vec<u8>]) -> u64 {
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = server.lane(&poller);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut ready = Vec::new();
    packets
        .iter()
        .map(|packet| {
            let ctx = udp_ctx(packet);
            let mut sent = Sent(0);
            let deadline = Instant::now() + Duration::from_secs(5);
            let before = test_alloc::allocations();
            server.begin_round();
            let now = Now::read();
            writer.clear();
            let submitted =
                lane.submit(packet, &ctx, Tag::default(), now.instant, now, &mut writer);
            if submitted == LaneDisposition::Submitted {
                lane.advance(&[], now.instant, &mut writer, &mut sent);
            } else {
                sent.0 += usize::from(!writer.buf.is_empty());
            }
            server.end_round();
            while sent.0 == 0 && Instant::now() < deadline {
                let wake = lane.next_wake().unwrap_or(deadline).min(deadline);
                let timeout = wake.saturating_duration_since(Instant::now());
                poller.wait(&mut ready, Some(timeout)).unwrap();
                server.begin_round();
                lane.advance(&ready, Instant::now(), &mut writer, &mut sent);
                server.end_round();
            }
            let allocations = test_alloc::allocations() - before;
            assert_eq!(sent.0, 1, "레인이 답 하나를 내야 합니다");
            allocations
        })
        .min()
        .unwrap()
}

fn on_wire(server: &NativeServer, name: &str) -> bool {
    let packet = crate::testing::query(7, name);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let disposition = server.handle_wire(&packet, &udp_ctx(&packet), &mut writer, Now::read());
    disposition == WireDisposition::Respond
}

fn udp_ctx(packet: &[u8]) -> RequestCtx<'_> {
    RequestCtx {
        src: CLIENT,
        transport: RtTransport::Do53Udp,
        raw: Some(packet),
        auth_identity: None,
    }
}
