use std::net::Ipv4Addr;
use std::time::Duration;

use onetdns_core::poll::Poller;
use onetdns_core::upstream::Pool;
use onetdns_core::SnapshotCell;
use onetdns_forward::Forwarder;
use onetdns_proto::{RData, ResponseCode};
use onetdns_runtime::LaneDisposition;

use super::*;
use crate::native::testing::{forwarding_to, q, server_over, spawn_parity_authority, TestLane};
use crate::resolver::dnssecfwd::ForwardValidationPolicy;
use crate::resolver::testing::over;

fn validation() -> ForwardValidateLayer {
    let policy = ForwardValidationPolicy {
        strict: false,
        permissive: true,
        ignore_cd: false,
        insecure_domains: Default::default(),
        root_key_sentinel: false,
        nsec3_max_iterations: 0,
        time_limit: Duration::from_secs(5),
        max_ttl: 86_400,
    };
    ForwardValidateLayer::new(Arc::new(SnapshotCell::from_pointee(vec![])), policy)
}

impl Recursive {
    pub(crate) fn resolve_with(
        &self,
        request: &Message,
        ask: impl FnOnce(&Message) -> ResolveOutcome,
    ) -> ResolveOutcome {
        match self.denial(request) {
            Some(denied) => ResolveOutcome::Response(denied),
            None => self.learn(request, ask(request)),
        }
    }
}

#[test]
fn a_lane_asks_from_every_layer_that_asks() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let silent = silent.local_addr().unwrap();
    let authority = spawn_parity_authority();
    let quiet = || Base::from(Forwarder::new(vec![silent], Duration::from_millis(100)));
    let answers = || forwarding_to(authority);
    let split = |to: Route| {
        let [forward, recursor] = match to {
            Route::Forward => [answers(), quiet()],
            Route::Recurse => [quiet(), answers()],
        };
        Backend::Split {
            routes: SplitRoutes::new(to, &[], &[]).unwrap(),
            forward: ForwardSlot::new(forward),
            recurse: Recursive {
                nsec: None,
                below_nx: None,
                recursor,
            },
        }
    };
    let zone = ("ok".to_string(), Backend::One(answers()).into());
    let stub = StubLayer::new(vec![zone]).unwrap();
    for (layer, chain) in [
        (
            "fallback",
            over(quiet(), FallbackLayer::new(answers())).into(),
        ),
        ("stubs", over(quiet(), stub).into()),
        ("forward", Chain::from(split(Route::Forward))),
        ("recurse", Chain::from(split(Route::Recurse))),
        ("validation", over(answers(), validation()).into()),
    ] {
        let server = server_over("", chain);
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(
            lane.submit(&q("ok.")),
            LaneDisposition::Submitted,
            "{layer}"
        );
        lane.finish();
        let answer = &lane.out.sent[0];
        let address = RData::A(Ipv4Addr::new(192, 0, 2, 1));
        assert!(
            matches!(&answer.answers[..], [record] if record.rdata == address),
            "{layer}: {answer:?}"
        );
    }
}

#[test]
fn a_query_that_found_no_room_does_not_count_against_its_name() {
    static NONE_LEFT: Pool = Pool::new(|| 0);
    static PLENTY: Pool = Pool::new(|| 64);
    let limited = over(
        forwarding_to(spawn_parity_authority()),
        NameRateLimitLayer::new(1, 2),
    );
    let server = server_over("", limited);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("nodata.")), LaneDisposition::Submitted);
    for _ in 0..3 {
        lane.net.limit_to(&NONE_LEFT);
        assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Full);
    }
    lane.net.limit_to(&PLENTY);
    assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Submitted);
    lane.finish();
    let rcodes = lane.out.sent.iter().map(|answer| answer.header.rcode);
    assert!(rcodes.eq([ResponseCode::NoError.0; 2]));
}
