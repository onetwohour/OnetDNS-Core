use super::*;

use std::sync::Arc;

use onetdns_core::poll::Poller;
use onetdns_core::BlockResponse;
use onetdns_proto::{Message, Name};
use onetdns_resolver::net::LaneNet;
use onetdns_runtime::Lane;

use crate::testing::*;

fn asking(name: &str, qtype: RecordType) -> Message {
    Message::query(7, Name::from_str(name).unwrap(), qtype)
}

#[test]
fn a_round_is_answered_under_the_conditions_it_began_with() {
    let rules = |text| onetdns_filter::build_from_str(text, "", BlockResponse::NxDomain);
    let server = server("");
    let poller = Poller::new().unwrap();
    let net = std::rc::Rc::new(LaneNet::new(&poller, &server.blocking));
    let mut lane = crate::lane::open(&server, net);
    let packet = asking("late.test", RecordType::A).try_encode().unwrap();
    let ctx = ctx();
    let blocked = |lane: &mut dyn Lane| {
        let (mut out, now) = (Writer::with_limit(1232), Now::read());
        lane.submit(
            &packet,
            &ctx,
            Default::default(),
            now.instant,
            now,
            &mut out,
        );
        !out.buf.is_empty() && out.buf[3] & 15 == 3
    };

    server.filter.store(Arc::new(rules("||late.test^")));
    let first = Arc::downgrade(&server.filter.load_full());
    lane.begin_round();
    assert_eq!(lane.stream_idle_timeout(), None);
    server.filter.store(Arc::new(rules("")));
    assert!(blocked(&mut lane), "라운드 도중에 규칙이 바뀌었습니다");
    lane.end_round();
    assert_eq!(
        first.strong_count(),
        0,
        "쉬는 레인이 옛 규칙을 쥐고 있습니다"
    );
    lane.begin_round();
    assert!(!blocked(&mut lane), "새 라운드가 옛 규칙으로 답했습니다");
    lane.end_round();

    update_features(&server, |features| features.tcp_keepalive_100ms = Some(50));
    assert_eq!(
        lane.stream_idle_timeout(),
        Some(std::time::Duration::from_secs(5))
    );
}
