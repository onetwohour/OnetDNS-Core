use super::*;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use onetdns_core::poll::Poller;
use onetdns_core::{BlockResponse, SnapshotCell};
use onetdns_proto::{Message, Name, RData, Record, RecordType, ResponseCode};
use onetdns_resolver::answer::negative_soa;
use onetdns_resolver::testing::{over, q, Resolver};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::testing::{
    ctx, negative_soa_ttl, server_over, shared_filter, update_features, TestLane, WireDisposition,
};
use crate::{NativeFeatures, NativeServer};

/// Each is asked twice, as the second comes from the cache.
#[test]
fn an_answer_the_server_changed_goes_out_as_changed() {
    struct TwoAddresses;
    impl Resolver for TwoAddresses {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut answer = base_response(request);
            let asked = &request.questions[0];
            for address in [[10, 0, 0, 1], [9, 9, 9, 9]] {
                let rdata = RData::A(address.into());
                if asked.qtype == RecordType::A {
                    let record = Record::new(asked.name.clone(), 300, rdata);
                    answer.answers.push(record);
                }
            }
            let soa = negative_soa(asked.name.clone(), Name::root(), Name::root(), 300);
            answer.authorities.push(soa);
            Some(answer)
        }
    }

    type Change = fn(&mut NativeFeatures);
    let changes: [(&str, Change, RecordType, [&[&str]; 2]); 3] = [
        (
            "사설 주소 제거",
            |features| features.rebind_protection = true,
            RecordType::A,
            [&["9.9.9.9"], &["9.9.9.9"]],
        ),
        (
            "순서 돌리기",
            |features| features.rrset_roundrobin = true,
            RecordType::A,
            [&["10.0.0.1", "9.9.9.9"], &["9.9.9.9", "10.0.0.1"]],
        ),
        (
            "DNS64",
            |features| {
                features.dns64_prefix =
                    Some([0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            },
            RecordType::AAAA,
            [&["64:ff9b::a00:1", "64:ff9b::909:909"]; 2],
        ),
    ];
    for (name, change, qtype, expected) in changes {
        let cache = onetdns_resolver::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
        let server = server_over("", over(Arc::new(TwoAddresses), cache));
        update_features(&server, |features| {
            features.wire.lanes.wire = true;
            change(features);
        });
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&server, &poller);
        let mut request = q("changed.example");
        request.questions[0].qtype = qtype;
        for expected in expected {
            lane.submit(&request);
            lane.finish();
            let sent = lane.out.sent.remove(0);
            let sent: Vec<_> = answer_ips(&sent.answers).collect();
            let expected: Vec<IpAddr> = expected.iter().map(|ip| ip.parse().unwrap()).collect();
            assert_eq!(sent, expected, "{name}");
        }
    }
}

#[test]
fn block_rcode_reflects_actual_response() {
    assert_eq!(
        block_rcode(&BlockResponse::Refused, RecordType::A),
        ResponseCode::Refused
    );
    assert_eq!(
        block_rcode(&BlockResponse::NoData, RecordType::A),
        ResponseCode::NoError
    );
    assert_eq!(
        block_rcode(&BlockResponse::ZeroIp, RecordType::A),
        ResponseCode::NoError
    );
    assert_eq!(
        block_rcode(&BlockResponse::NxDomain, RecordType::A),
        ResponseCode::NXDomain
    );

    let custom = BlockResponse::Custom {
        v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
        v6: None,
    };
    assert_eq!(block_rcode(&custom, RecordType::A), ResponseCode::NoError);
    assert_eq!(
        block_rcode(&custom, RecordType::AAAA),
        ResponseCode::NXDomain
    );
    assert_eq!(block_rcode(&custom, RecordType::MX), ResponseCode::NXDomain);
}

#[test]
fn zero_block_ttl_is_preserved_in_synthesized_responses() {
    let request = Message::query(1, Name::from_str("blocked.example").unwrap(), RecordType::A);
    let qname = request.questions[0].name.clone();

    let address = block_resp(&request, &qname, RecordType::A, BlockResponse::ZeroIp, 0);
    assert_eq!(address.answers[0].ttl, 0);

    let negative = policy_negative_resp(&request, &qname, ResponseCode::NXDomain, 0);
    assert_eq!(negative.authorities[0].ttl, 0);

    let missing_family = block_resp(
        &request,
        &qname,
        RecordType::AAAA,
        BlockResponse::Custom {
            v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            v6: None,
        },
        0,
    );
    assert_eq!(missing_family.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(negative_soa_ttl(&missing_family), 0);
}

#[test]
fn policy_soa_names_the_blocked_invalid_zone() {
    let request = Message::query(1, Name::from_str("blocked.example").unwrap(), RecordType::A);
    let qname = request.questions[0].name.clone();
    for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        let negative = policy_negative_resp(&request, &qname, code, 60);
        let RData::Soa(soa) = &negative.authorities[0].rdata else {
            panic!("SOA");
        };
        assert_eq!(soa.mname, Name::from_str("blocked.invalid").unwrap());
        assert_eq!(
            soa.rname,
            Name::from_str("hostmaster.blocked.invalid").unwrap()
        );
    }
}

#[test]
fn rcode_str_labels() {
    assert_eq!(rcode_str(ResponseCode::NoError), "NOERROR");
    assert_eq!(rcode_str(ResponseCode::ServFail), "SERVFAIL");
    assert_eq!(rcode_str(ResponseCode::NXDomain), "NXDOMAIN");
    assert_eq!(rcode_str(ResponseCode::Refused), "REFUSED");
    assert_eq!(rcode_str(ResponseCode(9)), "NOTAUTH");
    assert_eq!(rcode_str(ResponseCode(4095)), "UNKNOWN(4095)");
}

#[test]
fn dns64_synthesis_caps_ttl_with_negative_soa() {
    let owner = Name::from_str("v4only.test").unwrap();
    let answers = vec![Record::new(
        owner.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 10)),
    )];
    let mut prefix = [0u8; 16];
    prefix[..4].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
    let synthesized = synthesize_dns64(&answers, &prefix, Some(45));
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].ttl, 45);
    assert!(matches!(&synthesized[0].rdata, RData::Aaaa(_)));
}

#[test]
fn wire_store_does_not_leak_client_specific_cname_block() {
    struct CloakedAnswer;
    impl Resolver for CloakedAnswer {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut response = base_response(request);
            let name = request.questions.first().unwrap().name.clone();
            let tracker = Name::from_str("tracker.evil.example").unwrap();
            response
                .answers
                .push(Record::new(name, 300, RData::Cname(tracker.clone())));
            response.answers.push(Record::new(
                tracker,
                300,
                RData::A(Ipv4Addr::new(203, 0, 113, 9)),
            ));
            Some(response)
        }
    }

    let engine = onetdns_filter::build_from_str("", "", BlockResponse::ZeroIp).with_clients(vec![
        onetdns_filter::ClientPolicy::with_options(
            vec!["10.0.0.0/8".parse().unwrap()],
            vec![],
            vec![],
            &["tracker.evil.example".to_string()],
            &[],
            false,
            None,
        ),
    ]);
    let layer = over(
        Arc::new(CloakedAnswer),
        onetdns_resolver::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let server = NativeServer::over(shared_filter(SnapshotCell::from_pointee(engine)), layer, 60);

    let packet = Message::query(
        0x21,
        Name::from_str("cdn.publisher.example").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    let blocked_ctx = RequestCtx {
        src: "10.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };

    let request = Message::parse(&packet).unwrap();
    let blocked = server
        .handle(&request, &blocked_ctx)
        .expect("동기 경로 응답");
    assert!(
        blocked
            .answers
            .iter()
            .any(|r| matches!(&r.rdata, RData::A(ip) if ip.is_unspecified())),
        "차단 대상 클라이언트는 동기 경로에서 0.0.0.0을 받는다"
    );
    assert!(
        server
            .handle(&request, &ctx())
            .expect("동기 경로 응답")
            .answers
            .iter()
            .any(|r| matches!(&r.rdata, RData::A(ip) if *ip == Ipv4Addr::new(203, 0, 113, 9))),
        "차단 대상이 아닌 클라이언트는 참 응답을 받는다"
    );
    for client in [&blocked_ctx, &ctx()] {
        let mut out = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.handle_wire(&packet, client, &mut out, onetdns_runtime::Now::read()),
            WireDisposition::Fallback,
            "클라이언트별 규칙이 있으면 한 클라이언트의 답을 다른 클라이언트에게 주지 않는다"
        );
    }

    let plain_layer = over(
        Arc::new(CloakedAnswer),
        onetdns_resolver::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let plain = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            BlockResponse::ZeroIp,
        ))),
        plain_layer,
        60,
    );
    let mut out3 = onetdns_proto::Writer::with_limit(1232);
    plain.answer_packet(&packet, &ctx(), &mut out3, onetdns_runtime::Now::read());
    assert_eq!(
        plain.handle_wire(&packet, &ctx(), &mut out3, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "클라이언트별 규칙이 없으면 기존대로 wire 경로가 동작한다"
    );
}

#[test]
fn rebind_address_classification_blocks_all_non_public_forms() {
    for address in [
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert!(is_private_rdata(&RData::A(address)), "{address}");
    }
    assert!(!is_private_rdata(&RData::A(Ipv4Addr::new(8, 8, 8, 8))));

    let mapped_loopback = "::ffff:127.0.0.1".parse().unwrap();
    let documentation = "2001:db8::1".parse().unwrap();
    let public = "2606:4700:4700::1111".parse().unwrap();
    assert!(is_private_rdata(&RData::Aaaa(mapped_loopback)));
    assert!(is_private_rdata(&RData::Aaaa(documentation)));
    assert!(!is_private_rdata(&RData::Aaaa(public)));

    let mapped_hint = RData::Https {
        priority: 1,
        target: Name::root(),
        params: vec![(6, Box::from(mapped_loopback.octets()))].into_boxed_slice(),
    };
    assert!(is_private_rdata(&mapped_hint));
}

#[test]
fn rebind_filter_removes_private_data_from_every_dns_section() {
    let owner = Name::from_str("mail.example").unwrap();
    let mut response = Message::default();
    response.answers.push(Record::new(
        owner.clone(),
        60,
        RData::Mx {
            preference: 10,
            exchange: owner.clone(),
        },
    ));
    response.authorities.push(Record::new(
        owner.clone(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));
    response.additionals.push(Record::new(
        owner,
        60,
        RData::Aaaa("::ffff:127.0.0.1".parse().unwrap()),
    ));
    response
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());

    assert!(has_private_records(&response));
    strip_private_records(&mut response);
    assert!(!has_private_records(&response));
    assert_eq!(response.answers.len(), 1, "공개 MX 의미는 유지");
    assert!(response.authorities.is_empty());
    assert_eq!(response.additionals.len(), 1, "OPT는 유지");
    assert_eq!(response.additionals[0].rtype, RecordType::OPT);
}
