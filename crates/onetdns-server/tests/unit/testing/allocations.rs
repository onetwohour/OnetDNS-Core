use super::*;

use onetdns_core::test_alloc;
use onetdns_runtime::{Handler, SERVER_UDP_MAX};

pub const CLIENT: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)), 5353);

/// A doubling buffer grows on at most log2(RUN) + 1 queries, so the fewest is the cost.
pub const RUN: usize = 64;

pub struct Sent(pub usize);

impl LaneSink for Sent {
    fn answer(&mut self, _: &Asker, _: &mut Vec<u8>) {
        self.0 += 1;
    }
}

pub fn same(name: &str) -> Vec<Vec<u8>> {
    (0..RUN)
        .map(|_| onetdns_core::test_sockets::query(7, name))
        .collect()
}

pub fn fresh(prefix: &str) -> Vec<Vec<u8>> {
    (0..RUN)
        .map(|i| onetdns_core::test_sockets::query(7, &format!("{prefix}{i:04}")))
        .collect()
}

pub fn fewest(server: &NativeServer, packets: &[Vec<u8>]) -> u64 {
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = server.lane(&poller);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut ready = Vec::new();
    packets
        .iter()
        .map(|packet| {
            let ctx = udp_ctx(packet);
            let mut sent = Sent(0);
            let deadline = Instant::now() + onetdns_core::test_time::WAIT;
            let before = test_alloc::allocations();
            lane.begin_round();
            let now = Now::read();
            writer.clear();
            let submitted =
                lane.submit(packet, &ctx, Tag::default(), now.instant, now, &mut writer);
            if submitted == LaneDisposition::Submitted {
                lane.advance(&[], now, &mut writer, &mut sent);
            } else {
                sent.0 += usize::from(!writer.buf.is_empty());
            }
            lane.end_round();
            while sent.0 == 0 && Instant::now() < deadline {
                let wake = lane.next_wake().unwrap_or(deadline).min(deadline);
                let timeout = wake.saturating_duration_since(Instant::now());
                poller.wait(&mut ready, Some(timeout)).unwrap();
                lane.begin_round();
                lane.advance(&ready, Now::read(), &mut writer, &mut sent);
                lane.end_round();
            }
            let allocations = test_alloc::allocations() - before;
            assert_eq!(sent.0, 1, "레인이 답 하나를 내야 합니다");
            allocations
        })
        .min()
        .unwrap()
}

pub fn on_wire(server: &NativeServer, name: &str) -> bool {
    let packet = onetdns_core::test_sockets::query(7, name);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let disposition = server.handle_wire(&packet, &udp_ctx(&packet), &mut writer, Now::read());
    disposition == WireDisposition::Respond
}

pub fn udp_ctx(packet: &[u8]) -> RequestCtx<'_> {
    RequestCtx {
        src: CLIENT,
        transport: RtTransport::Do53Udp,
        raw: Some(packet),
        auth_identity: None,
    }
}
