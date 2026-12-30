//! How many times the thread that answers a query allocates for it, on each path a query takes.
//! Unlike a latency, the count does not move with the load on the machine, so it can fail a change.

use super::*;
use crate::generation::testing::QueryHandler;
use onetdns_core::test_alloc;
use onetdns_proto::Writer;
use onetdns_runtime::{process_datagram, Now, WireDisposition, SERVER_UDP_MAX};

const CLIENT: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)), 5353);

/// Queries each path answers. A buffer that doubles grows on at most log2(RUN) + 1 of them, so the
/// fewest any query took is what the path costs once nothing grows.
const RUN: usize = 64;

#[test]
fn each_answer_path_allocates_as_often_as_pinned() {
    let open = handler("");
    let structured = handler("min_ttl = 1\n");
    let (recursing, _stats) =
        parity_server_recording(spawn_parity_authority(), Parity::Recurse, true);
    let counts = [
        ("wire hit", fewest(open.server(), &same("hit.test"))),
        ("wire block", fewest(open.server(), &same("blocked.test"))),
        ("forward miss", fewest(open.server(), &fresh("miss-"))),
        (
            "structured hit",
            fewest(structured.server(), &same("hit.test")),
        ),
        ("recursion miss", fewest(&recursing, &fresh("r"))),
    ];
    assert!(
        on_wire(open.server(), "hit.test"),
        "기본 설정의 적중은 wire 레인이 답해야 합니다"
    );
    assert!(
        !on_wire(structured.server(), "hit.test"),
        "min_ttl 이 wire 레인을 닫아야 구조화 적중을 잽니다"
    );
    // The Windows poller keeps its own list of sockets. On Linux the resolution keeps a socket for
    // its next walk.
    let recursion = if cfg!(windows) {
        39
    } else if cfg!(any(target_os = "linux", target_os = "android")) {
        37
    } else {
        36
    };
    assert_eq!(
        counts,
        [
            ("wire hit", 0),
            ("wire block", 0),
            ("forward miss", 21),
            ("structured hit", 4),
            ("recursion miss", recursion),
        ],
        "늘었으면 새 할당을 없애고, 줄었으면 고정값을 낮춥니다"
    );
}

#[test]
fn a_miss_in_the_reactor_lane_allocates_as_often_as_pinned() {
    let lane = |parity| {
        let (server, _stats) = parity_server_recording(spawn_parity_authority(), parity, true);
        fewest_in_lane(&server, &fresh("l"))
    };
    assert_eq!(
        [
            ("recursion", lane(Parity::Recurse)),
            ("forwarding", lane(Parity::Forward)),
        ],
        [("recursion", 24), ("forwarding", 19)],
        "늘었으면 새 할당을 없애고, 줄었으면 고정값을 낮춥니다"
    );
}

#[test]
fn a_query_that_waits_takes_no_more_than_its_room() {
    use onetdns_core::upstream::EXCHANGE_BYTES;
    use onetdns_runtime::{LaneDisposition, Tag};

    // What Linux keeps for the socket.
    const KERNEL: usize = 3 << 10;
    // As many as fill the room before it doubles.
    const WAITING: usize = 512;
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let name = ["a".repeat(63), "b".repeat(63), "c".repeat(63)].join(".");
    for parity in [Parity::Recurse, Parity::Forward] {
        let upstream = silent.local_addr().unwrap();
        let (server, _stats) = parity_server_recording(upstream, parity, true);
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
            "질의 하나가 {each}바이트를 쥡니다"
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

/// Answers each packet as a UDP worker answers a datagram.
fn fewest(server: &NativeServer, packets: &[Vec<u8>]) -> u64 {
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    packets
        .iter()
        .map(|packet| {
            let before = test_alloc::allocations();
            server.begin_round();
            let answered = process_datagram(server, packet, CLIENT, Now::read(), &mut writer);
            server.end_round();
            let allocations = test_alloc::allocations() - before;
            assert!(answered, "응답이 나가야 합니다");
            allocations
        })
        .min()
        .unwrap()
}

/// Answers each packet as the worker that drives a lane answers a miss: the lane takes the query in
/// one round and sends its answer in a later one.
fn fewest_in_lane(server: &NativeServer, packets: &[Vec<u8>]) -> u64 {
    use onetdns_core::poll::Poller;
    use onetdns_runtime::{Asker, LaneDisposition, LaneSink, Tag};

    struct Sent(usize);

    impl LaneSink for Sent {
        fn answer(&mut self, _asker: &Asker, _wire: &[u8]) {
            self.0 += 1;
        }

        fn hold(&mut self, _asker: Asker, _packet: Box<[u8]>, _received: Instant) {
            panic!("레인이 답 대신 질의를 넘겼습니다");
        }
    }

    let poller = Poller::new().unwrap();
    let mut lane = server.lane(&poller);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut ready = Vec::new();
    packets
        .iter()
        .map(|packet| {
            let ctx = udp_ctx(packet);
            let mut sent = Sent(0);
            // The resolver gives up after its timeout and the lane then answers SERVFAIL.
            let deadline = Instant::now() + Duration::from_secs(5);
            let before = test_alloc::allocations();
            server.begin_round();
            let now = Now::read();
            writer.clear();
            let submitted =
                lane.submit(packet, &ctx, Tag::default(), now.instant, now, &mut writer);
            lane.advance(&[], now.instant, &mut writer, &mut sent);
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
            assert_eq!(
                submitted,
                LaneDisposition::Submitted,
                "레인이 받아야 합니다"
            );
            assert_eq!(sent.0, 1, "레인이 답 하나를 내야 합니다");
            allocations
        })
        .min()
        .unwrap()
}

/// Whether the wire lane answers `name` without the query being parsed.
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
