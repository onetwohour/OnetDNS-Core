use super::*;

use onetdns_authority::{parse_zone, Zone, ZoneStore};
use onetdns_core::RateLimiter;
use onetdns_dnssec::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};
use onetdns_proto::{Name, Writer};

use crate::edns::OPT_NSID;

const HOSTS: &str = "\
@ 300 IN NS ns
@ 300 IN NS ns.elsewhere.example.
@ 300 IN MX 10 mail
@ 300 IN A 192.0.2.7
ns 300 IN A 192.0.2.1
mail 300 IN A 192.0.2.2
mail 300 IN AAAA 2001:db8::2
alias 300 IN CNAME step
step 300 IN CNAME mail
lost 300 IN CNAME nowhere
out 300 IN CNAME host.elsewhere.example.
moved 300 IN DNAME sub
host.sub 300 IN A 192.0.2.3
a.b.deep 300 IN TXT \"deep\"
*.wild 300 IN A 192.0.2.4
_sip._tcp 300 IN SRV 1 1 5060 mail
svc 300 IN HTTPS 1 . alpn=h2
cut 300 IN NS ns.cut
ns.cut 300 IN A 192.0.2.5
safe 300 IN NS ns.safe
safe 300 IN DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000
ns.safe 300 IN A 192.0.2.6
";

const NAMES: [&str; 18] = [
    "",
    "ns.",
    "MAIL.",
    "alias.",
    "lost.",
    "out.",
    "host.moved.",
    "moved.",
    "deep.",
    "x.b.deep.",
    "q.wild.",
    "*.wild.",
    "_sip._tcp.",
    "svc.",
    "big.",
    "x.cut.",
    "safe.",
    "nx.",
];

const TYPES: [RecordType; 11] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::NS,
    RecordType::MX,
    RecordType::SRV,
    RecordType::TXT,
    RecordType::HTTPS,
    RecordType::SOA,
    RecordType::DS,
    RecordType::DNSKEY,
    RecordType::ANY,
];

pub(in crate::tests) fn zone(origin: &str, mode: Option<DenialMode>) -> Zone {
    let big: String = (0..40)
        .map(|at| format!("big 300 IN TXT \"{at:040}\"\n"))
        .collect();
    let text = format!("$ORIGIN {origin}.\n@ 300 IN SOA ns host 1 300 60 3600 60\n{HOSTS}{big}");
    let zone = parse_zone(&text, origin).unwrap();
    let Some(mode) = mode else {
        return zone;
    };
    let signer = ZoneSigner::generate(zone.origin().clone(), [3; 32]);
    let records: Vec<Record> = zone.all_records().collect();
    let signed = sign_zone_with(&records, &signer, onetdns_core::unix_now(), &mode);
    Zone::from_records(signed).unwrap()
}

pub(in crate::tests) fn serving(
    zones: &[Zone],
    limiters: Vec<Arc<dyn RateLimiter>>,
    minimal: bool,
) -> NativeServer {
    let authority = over(Arc::new(FixedAnswer), zone_layer(zones.iter().cloned()));
    let mut chains = Chains::from(over(
        authority,
        onetdns_resolver::layers::AcmeChallengeLayer,
    ));
    chains.minimal_responses = minimal;
    server_over("", chains).limited_by(limiters)
}

pub(in crate::tests) fn asking(
    name: &str,
    qtype: RecordType,
    edns: Option<(u16, bool)>,
) -> Message {
    let mut request = Message::query(9, Name::from_str(name).unwrap(), qtype);
    if let Some((udp_payload, dnssec_ok)) = edns {
        let mut edns = Edns::default();
        edns.udp_payload = udp_payload;
        edns.dnssec_ok = dnssec_ok;
        request.additionals.push(edns.try_to_record().unwrap());
    }
    request
}

fn on_lane(server: &NativeServer, request: &Message, ctx: &RequestCtx<'_>) -> Option<Vec<u8>> {
    let mut out = Writer::with_limit(1232);
    let packet = request.try_encode().unwrap();
    let disposition = server.handle_wire(&packet, ctx, &mut out, onetdns_runtime::Now::read());
    assert_eq!(out.limit(), 1232);
    if disposition == WireDisposition::Fallback {
        assert!(out.buf.is_empty(), "물러설 때 쓰던 답을 남겼습니다");
        return None;
    }
    Some(out.buf)
}

#[test]
fn the_lane_and_the_structured_path_give_a_zones_answers_alike() {
    let nsec3 = DenialMode::Nsec3(Nsec3Params {
        iterations: 0,
        salt: vec![0xab],
    });
    let origins = [
        ("plain.test", None),
        ("nsec.test", Some(DenialMode::Nsec)),
        ("nsec3.test", Some(nsec3)),
    ];
    let zones = origins
        .each_ref()
        .map(|(origin, mode)| zone(origin, mode.clone()));
    let mut taken = 0;
    for minimal in [false, true] {
        let server = serving(&zones, vec![], minimal);
        for (origin, _) in &origins {
            for (name, qtype) in NAMES
                .iter()
                .flat_map(|name| TYPES.map(|qtype| (name, qtype)))
            {
                for edns in [
                    None,
                    Some((512, true)),
                    Some((1232, false)),
                    Some((1232, true)),
                ] {
                    let request = asking(&format!("{name}{origin}"), qtype, edns);
                    let what = format!("{name}{origin} {qtype:?} {edns:?} minimal={minimal}");
                    let structured = server.handle(&request, &ctx()).unwrap();
                    let mut expected = Writer::with_limit(1232);
                    onetdns_runtime::encode_for(
                        RtTransport::Do53Udp,
                        &request,
                        &structured,
                        &mut expected,
                    );
                    let truncated = expected.buf[2] & 2 != 0;
                    let lane = on_lane(&server, &request, &ctx());
                    assert_eq!(
                        lane.is_none(),
                        truncated || qtype == RecordType::ANY,
                        "{what}"
                    );
                    if let Some(lane) = lane {
                        assert_eq!(lane, expected.buf, "{what}");
                        taken += 1;
                    }
                }
            }
        }
    }
    assert!(taken > 0);
}

fn answers_alike(server: &NativeServer, request: &Message) -> Message {
    let structured = server.handle(request, &ctx()).unwrap();
    if let Some(lane) = on_lane(server, request, &ctx()) {
        let mut expected = Writer::with_limit(1232);
        onetdns_runtime::encode_for(RtTransport::Do53Udp, request, &structured, &mut expected);
        assert_eq!(lane, expected.buf, "{:?}", request.questions);
    }
    structured
}

#[test]
fn a_zones_answer_passes_the_filter_and_safe_search() {
    let mut parts = onetdns_filter::EngineParts::default();
    parts.block = onetdns_filter::DomainSet::of_domains(["mail.plain.test", "sub.plain.test"]);
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    let server = serving(&[zone("plain.test", None)], vec![], false);
    server.filter.store(Arc::new(engine));
    for (name, blocked) in [
        ("mail", true),
        ("alias", true),
        ("host.moved", true),
        ("ns", false),
        ("lost", false),
    ] {
        let request = asking(&format!("{name}.plain.test"), RecordType::A, None);
        let answer = answers_alike(&server, &request);
        assert_eq!(answer.answers.is_empty(), blocked, "{name}");
    }

    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text("32.2.2.0.192.rpz-ip CNAME .\n", &mut parts);
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    server.filter.store(Arc::new(engine));
    for (name, blocked) in [("mail", true), ("ns", false)] {
        let request = asking(&format!("{name}.plain.test"), RecordType::A, None);
        let answer = answers_alike(&server, &request);
        assert_eq!(answer.answers.is_empty(), blocked, "{name}");
    }

    let on = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let server = serving(&[zone("bing.com", None)], vec![], false).with_safe_search(on);
    let answer = answers_alike(&server, &asking("www.bing.com", RecordType::A, None));
    assert_eq!(answer.answers[0].rtype, RecordType::CNAME);
}

#[test]
fn the_lane_leaves_acme_challenges_and_options_to_the_structured_path() {
    let server = serving(&[zone("plain.test", None)], vec![], false);
    let takes = |request: &Message| on_lane(&server, request, &ctx()).is_some();
    let challenge = "_ACME-challenge.mail.plain.test";
    assert!(!takes(&asking(challenge, RecordType::TXT, None)));
    assert!(takes(&asking(challenge, RecordType::A, None)));
    assert!(takes(&asking("mail.plain.test", RecordType::TXT, None)));

    let mut asks_nsid = asking("mail.plain.test", RecordType::A, None);
    let mut edns = Edns::default();
    edns.options.push((OPT_NSID, Vec::new()));
    asks_nsid.additionals.push(edns.try_to_record().unwrap());
    assert!(!takes(&asks_nsid));
}

#[test]
fn a_zones_answer_on_the_lane_keeps_what_the_query_carried() {
    let server = serving(&[zone("plain.test", None)], vec![], false);
    let mut request = asking("mail.plain.test", RecordType::A, Some((1232, false)));
    request.header.id = 0x4567;
    request.header.checking_disabled = true;
    let lane = on_lane(&server, &request, &ctx()).expect("레인의 답");
    assert_eq!(on_lane(&server, &request, &tcp_ctx()).as_ref(), Some(&lane));
    let header = Message::parse(&lane).unwrap().header;
    assert_eq!(header.id, 0x4567);
    assert!(header.authoritative && header.recursion_available && header.checking_disabled);
    let answer = answers_alike(&server, &request);
    let opt = Edns::from_record(answer.opt().unwrap()).unwrap();
    assert_eq!((opt.version, opt.dnssec_ok), (0, false));
    assert!(opt.options.is_empty());
}

#[test]
fn a_closed_lane_leaves_a_zones_answers_to_the_structured_path() {
    let server = serving(&[zone("plain.test", None)], vec![], false);
    update_features(&server, |features| features.wire.lanes.authority = false);
    let request = asking("q.wild.plain.test", RecordType::A, None);
    for ctx in [ctx(), tcp_ctx()] {
        assert!(
            on_lane(&server, &request, &ctx).is_none(),
            "{:?}",
            ctx.transport
        );
    }
}

#[test]
fn authority_lane_answers_ignore_settings_that_leave_it_open() {
    use onetdns_resolver::layers::{LocalOnlyLayer, LocalOnlyNames};
    use std::sync::atomic::AtomicU32;

    let names = Arc::new(LocalOnlyNames::new(true, true, true));
    let local_only = LocalOnlyLayer::new(names, Arc::new(AtomicU32::new(60)));
    let zones = zone_layer(["lan", "home.arpa"].map(|origin| zone(origin, None)));
    let chain = over(over(Arc::new(FixedAnswer), local_only), zones);
    let server = server_over("", chain).with_features(NativeFeatures {
        nsid: Some(b"ns1".to_vec()),
        padding_block: 128,
        ..NativeFeatures::default()
    });

    let outside = asking("wpad", RecordType::A, None);
    assert_eq!(
        server.handle(&outside, &ctx()).unwrap().header.rcode,
        ResponseCode::NXDomain.0,
        "영역 밖의 점 없는 이름은 로컬 전용 계층이 막아야 합니다"
    );
    for name in ["lan", "mail.home.arpa"] {
        let request = asking(name, RecordType::A, Some((1232, false)));
        assert!(on_lane(&server, &request, &ctx()).is_some(), "{name}");
        let answer = answers_alike(&server, &request);
        assert_eq!(answer.header.rcode, ResponseCode::NoError.0, "{name}");
        assert_eq!(answer.answers.len(), 1, "{name}");
    }

    let mut asks_nsid = asking("lan", RecordType::A, None);
    let mut edns = Edns::default();
    edns.options.push((OPT_NSID, Vec::new()));
    asks_nsid.additionals.push(edns.try_to_record().unwrap());
    assert!(on_lane(&server, &asks_nsid, &ctx()).is_none());
    let answer = server.handle(&asks_nsid, &ctx()).unwrap();
    let echoed = Edns::from_record(answer.opt().unwrap()).unwrap();
    assert!(echoed.options.contains(&(OPT_NSID, b"ns1".to_vec())));
}

#[test]
fn a_dynamic_record_answers_only_its_type_ahead_of_a_zone() {
    let record = onetdns_config::DynamicRecord {
        name: "mail.plain.test".into(),
        qtype: "A".into(),
        mode: "random".into(),
        values: vec!["192.0.2.80".into()],
        ttl: 30,
        ..Default::default()
    };
    let dynamic = onetdns_resolver::layers::DynamicRecordLayer::new(&[record], &Default::default());
    let zones = over(
        Arc::new(FixedAnswer),
        zone_layer([zone("plain.test", None)]),
    );
    let server = server_over("", over(zones, dynamic.unwrap()));
    let address = asking("mail.plain.test", RecordType::A, None);
    let answer = answers_alike(&server, &address);
    assert_eq!(answer.answers[0].ttl, 30);
    assert!(on_lane(&server, &address, &ctx()).is_none());
    for other in [
        asking("mail.plain.test", RecordType::AAAA, None),
        asking("ns.plain.test", RecordType::A, None),
    ] {
        assert!(on_lane(&server, &other, &ctx()).is_some());
    }
}

#[test]
fn a_new_zone_hides_what_the_cache_kept_for_its_names() {
    let store = Arc::new(SnapshotCell::from_pointee(ZoneStore::default()));
    let layer = onetdns_resolver::layers::AuthorityLayer::new(store.clone());
    let server = server_over("||blocked.test^", over(fixed_answer_cache(), layer));
    let request = asking("alias.plain.test", RecordType::A, None);
    let packet = request.try_encode().unwrap();
    let now = onetdns_runtime::Now::read();
    server.answer_packet(&packet, &ctx(), &mut Writer::new(), now);
    let kept = on_lane(&server, &request, &ctx()).expect("캐시한 답");
    assert_eq!(Message::parse(&kept).unwrap().answers.len(), 1);

    store.store(Arc::new(ZoneStore::from_iter([zone("plain.test", None)])));
    assert!(on_lane(&server, &request, &ctx()).is_none());
    let mut out = Writer::new();
    server.answer_packet(&packet, &ctx(), &mut out, now);
    assert_eq!(Message::parse(&out.buf).unwrap().answers.len(), 3);
}

struct Always(RateDecision);

impl RateLimiter for Always {
    fn check(&self, _: &ClientInfo) -> RateDecision {
        self.0
    }

    fn refund(&self, _: &ClientInfo) {}
}

#[test]
fn a_client_over_its_rate_is_refused_on_the_lane() {
    let request = asking("mail.plain.test", RecordType::A, None);
    for (decision, refused) in [
        (RateDecision::Permit, false),
        (RateDecision::Throttle, true),
    ] {
        let limiter = Arc::new(Always(decision));
        let server = serving(&[zone("plain.test", None)], vec![limiter], false);
        for list in ["", "||mail.plain.test^"] {
            let engine = onetdns_filter::build_from_str(list, "", BlockResponse::NxDomain);
            server.filter.store(Arc::new(engine));
            let answer = on_lane(&server, &request, &ctx()).expect("레인의 답");
            let rcode = Message::parse(&answer).unwrap().header.rcode;
            assert_eq!(rcode == ResponseCode::ServFail.0, refused, "{list}");
        }
    }
}
