use super::*;
use onetdns_core::poll::Poller;
use onetdns_core::BlockResponse;
use onetdns_proto::{Edns, Message, Name, EDNS_PADDING};
use onetdns_runtime::{encode_for, Lane};
use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::native::net::LaneNet;
use crate::native::testing::*;
use crate::testing::upstream_answering;

fn asking(name: &str, qtype: ApRt) -> Message {
    Message::query(7, Name::from_str(name).unwrap(), qtype)
}

fn on_wire(server: &NativeServer, request: &Message, ctx: &RequestCtx<'_>) -> bool {
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(server, &poller);
    for _ in 0..2 {
        lane.submit_from(request, ctx);
        lane.finish();
    }
    let structured = || {
        let mut out = Writer::with_limit(1232);
        let answer = server.handle(request, ctx).unwrap();
        encode_for(ctx.transport, request, &answer, &mut out);
        out.buf
    };
    let before = structured();
    let mut out = Writer::with_limit(1232);
    let packet = request.try_encode().unwrap();
    let answered = server.handle_wire(&packet, ctx, &mut out, Now::read());
    if answered == WireDisposition::Fallback {
        assert!(out.buf.is_empty());
        return false;
    }
    assert!(
        [before, structured()].contains(&out.buf),
        "{:?}",
        request.questions
    );
    true
}

#[test]
fn a_setting_keeps_off_the_wire_only_the_queries_it_changes() {
    let hit = asking("hit.test", ApRt::A);
    let ipv6 = asking("hit.test", ApRt::AAAA);
    let own = asking("own.test", ApRt::A);
    let mut padded = hit.clone();
    let mut edns = Edns::default();
    edns.options.push((EDNS_PADDING, vec![0; 4]));
    padded.additionals.push(edns.try_to_record().unwrap());

    let plain = configured("");
    for (set, changed) in [
        ("block_aaaa = true", Some(&ipv6)),
        ("dns64_prefix = \"64:ff9b::/96\"", Some(&ipv6)),
        ("edns_padding_block = 128", Some(&padded)),
        ("safe_search = true", Some(&asking("www.bing.com", ApRt::A))),
        (
            "[[views]]\nname = \"home\"\nclients = [\"127.0.0.1\"]\nlocal_a = [[\"own.test\", \"192.0.2.9\"]]",
            Some(&own),
        ),
        (
            "[[dynamic_records]]\nname = \"own.test\"\nvalues = [\"192.0.2.80\"]",
            Some(&own),
        ),
        ("ecs_mode = \"strip\"", None),
        (
            "domain_needed = true\nbogus_priv = true\nempty_zones = true",
            None,
        ),
    ] {
        let configured = configured(set);
        assert!(on_wire(configured.server(), &hit, &ctx()), "{set}");
        if let Some(changed) = changed {
            assert!(on_wire(plain.server(), changed, &ctx()), "{set}");
            assert!(!on_wire(configured.server(), changed, &ctx()), "{set}");
        }
    }

    let strict = configured("cookies = \"strict\"");
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    assert!(on_wire(strict.server(), &hit, &tcp));
    assert!(!on_wire(strict.server(), &hit, &ctx()));

    let limited = configured("name_ratelimit_per_sec = 1000");
    assert!(!on_wire(limited.server(), &hit, &ctx()));
}

#[test]
fn a_client_with_its_own_upstreams_has_its_own_answers_on_the_wire() {
    let own = upstream_answering(Ipv4Addr::new(192, 0, 2, 7));
    let handler = configured(&format!(
        "[[clients]]\nname = \"kid\"\nids = [\"127.0.0.9/32\"]\nupstreams = [\"udp://{own}\"]"
    ));
    let server = handler.server();
    let kid = RequestCtx {
        src: "127.0.0.9:5353".parse().unwrap(),
        ..ctx()
    };
    let request = asking("hit.test", ApRt::A);
    for (client, last) in [(&kid, 7), (&ctx(), 1), (&kid, 7)] {
        assert!(on_wire(server, &request, client), "{last}");
        let answer = server.handle(&request, client).unwrap();
        let address = Ipv4Addr::new(192, 0, 2, last);
        assert_eq!(answer.answers[0].rdata, onetdns_proto::RData::A(address));
    }
}

#[test]
fn a_round_is_answered_under_the_conditions_it_began_with() {
    let rules = |text| onetdns_filter::build_from_str(text, "", BlockResponse::NxDomain);
    let server = server("");
    let poller = Poller::new().unwrap();
    let net = std::rc::Rc::new(LaneNet::new(&poller, &server.blocking));
    let mut lane = crate::native::lane::open(&server, net);
    let packet = asking("late.test", ApRt::A).try_encode().unwrap();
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
