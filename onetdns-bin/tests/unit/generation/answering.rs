use std::net::Ipv4Addr;

use onetdns_core::poll::Poller;
use onetdns_core::test_sockets::{udp_server, upstream_answering};
use onetdns_proto::{Edns, Message, Name, RData, RecordType, Writer, EDNS_PADDING};
use onetdns_runtime::{encode_for, Now, RequestCtx, Transport};
use onetdns_server::testing::{allocations, ctx, update_features, TestLane, WireDisposition};
use onetdns_server::NativeServer;

use crate::generation::testing::QueryHandler;

fn asking(name: &str, qtype: RecordType) -> Message {
    Message::query(7, Name::from_str(name).unwrap(), qtype)
}

fn configured(extra: &str) -> QueryHandler {
    let upstream = udp_server(([127, 0, 0, 1], 0), |request| {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let answer = match request.questions[0].qtype {
            RecordType::AAAA => RData::Aaaa(address.to_ipv6_mapped()),
            _ => RData::A(address),
        };
        onetdns_core::test_sockets::answer_for(request, answer)
    });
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
    let hit = asking("hit.test", RecordType::A);
    let ipv6 = asking("hit.test", RecordType::AAAA);
    let own = asking("own.test", RecordType::A);
    let mut padded = hit.clone();
    let mut edns = Edns::default();
    edns.options.push((EDNS_PADDING, vec![0; 4]));
    padded.additionals.push(edns.try_to_record().unwrap());

    let plain = configured("");
    for (set, changed) in [
        ("block_aaaa = true", Some(&ipv6)),
        ("dns64_prefix = \"64:ff9b::/96\"", Some(&ipv6)),
        ("edns_padding_block = 128", Some(&padded)),
        ("safe_search = true", Some(&asking("www.bing.com", RecordType::A))),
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
    let request = asking("hit.test", RecordType::A);
    for (client, last) in [(&kid, 7), (&ctx(), 1), (&kid, 7)] {
        assert!(on_wire(server, &request, client), "{last}");
        let answer = server.handle(&request, client).unwrap();
        let address = Ipv4Addr::new(192, 0, 2, last);
        assert_eq!(answer.answers[0].rdata, onetdns_proto::RData::A(address));
    }
}

#[test]
fn each_answer_path_allocates_as_often_as_pinned() {
    let open = configured("");
    let structured = configured("");
    update_features(structured.server(), |features| {
        features.wire.lanes.wire = false
    });
    let counts = [
        (
            "wire hit",
            allocations::fewest(open.server(), &allocations::same("hit.test")),
        ),
        (
            "wire block",
            allocations::fewest(open.server(), &allocations::same("blocked.test")),
        ),
        (
            "forward miss",
            allocations::fewest(open.server(), &allocations::fresh("miss-")),
        ),
        (
            "structured hit",
            allocations::fewest(structured.server(), &allocations::same("hit.test")),
        ),
    ];
    assert!(
        allocations::on_wire(open.server(), "hit.test"),
        "기본 설정의 적중은 wire 레인이 답해야 합니다"
    );
    assert!(
        !allocations::on_wire(structured.server(), "hit.test"),
        "wire 레인을 닫아야 구조화 적중을 잽니다"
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
