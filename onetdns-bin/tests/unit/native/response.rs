use super::*;
use crate::native::testing::{
    big_zone_store, ctx, fixed_answer_cache, negative_soa_ttl, q, server, server_over,
    shared_filter, update_features, TestLane, WireDisposition,
};
use crate::resolver::chain::Chains;
use crate::resolver::testing::over;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use onetdns_core::poll::Poller;
use onetdns_core::{BlockResponse, SnapshotCell};
use onetdns_dnssec::tsig;
use onetdns_proto::{
    DnsClass, Edns, Message, Name as ApName, RData as ApRData, Record as ApRecord, RecordType,
    RecordType as ApRt, ResponseCode,
};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::native::{NativeFeatures, NativeServer};
use crate::resolver::testing::Resolver;

/// Each is asked twice, as the second comes from the cache.
#[test]
fn an_answer_the_server_changed_goes_out_as_changed() {
    struct TwoAddresses;
    impl Resolver for TwoAddresses {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut answer = base_response(request);
            let asked = &request.questions[0];
            for address in [[10, 0, 0, 1], [9, 9, 9, 9]] {
                let rdata = ApRData::A(address.into());
                if asked.qtype == RecordType::A {
                    let record = ApRecord::new(asked.name.clone(), 300, rdata);
                    answer.answers.push(record);
                }
            }
            let soa = negative_soa(asked.name.clone(), ApName::root(), ApName::root(), 300);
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
        let cache = crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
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
fn an_answer_that_became_servfail_goes_out_empty() {
    let server = server_over("", fixed_answer_cache());
    update_features(&server, |features| features.padding_block = 1 << 17);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut edns = Edns::default();
    edns.options.push((onetdns_proto::EDNS_PADDING, Vec::new()));
    let mut request = q("padded.example");
    request.additionals.push(edns.try_to_record().unwrap());
    lane.submit(&request);
    lane.finish();
    let sent = lane.out.sent.remove(0);
    assert_eq!(sent.header.rcode, ResponseCode::ServFail.0);
    assert!(sent.answers.is_empty(), "캐시에 담긴 답을 냈습니다");
}

#[test]
fn a_tsig_of_the_upstream_reaches_no_client() {
    struct Signs;
    impl Resolver for Signs {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut answer = base_response(request);
            answer.header.recursion_available = false;
            let signature = ApRData::Unknown(250, vec![0; 16]);
            let signature = ApRecord::new(ApName::root(), 0, signature);
            answer.additionals.push(signature);
            Some(answer)
        }
    }
    let key = tsig::TsigKey::new(ApName::from_str("k").unwrap(), vec![7; 32]).unwrap();
    let server = server_over("", Arc::new(Signs)).with_tsig(vec![key.clone()], false);
    let plain = server.handle(&q("a.example"), &ctx()).unwrap();
    assert!(plain.additionals.is_empty());
    assert!(
        plain.header.recursion_available,
        "서명된 응답으로 보고 그대로 보냈습니다"
    );

    let mut request = q("a.example");
    let now = onetdns_core::unix_now();
    let mac = tsig::sign_message(&mut request, &key, now, None).unwrap();
    let raw = request.try_encode().unwrap();
    let signed = RequestCtx {
        raw: Some(&raw),
        ..ctx()
    };
    let signed = server.handle(&request, &signed).unwrap();
    assert_eq!(signed.additionals.len(), 1);
    tsig::verify_message(&signed, &key, onetdns_core::unix_now(), Some(&mac)).unwrap();
}

#[test]
fn an_upstream_opt_gives_way_to_this_servers_but_for_its_reasons() {
    use onetdns_proto::EDE_OPTION;

    let upstream = |options: Vec<(u16, Vec<u8>)>| {
        let mut answer = Message::default();
        let edns = Edns {
            udp_payload: 4096,
            dnssec_ok: true,
            options,
            ..Edns::default()
        };
        answer.additionals.push(edns.try_to_record().unwrap());
        answer
    };
    let reason = (EDE_OPTION, vec![0, 22, b'r']);
    let cookie = (crate::native::OPT_COOKIE, vec![7; 24]);
    let answer = finalize_answer(upstream(vec![reason.clone()]), None);
    assert!(
        answer.opt().is_none(),
        "OPT 없는 질의에 업스트림 OPT를 담아 보냈습니다"
    );

    let ours = Edns {
        udp_payload: 1232,
        options: vec![(crate::native::OPT_NSID, vec![1])],
        ..Edns::default()
    };
    let sent = |options| {
        let answer = finalize_answer(upstream(options), Some(ours.clone()));
        let edns = answer.opt().and_then(Edns::from_record).unwrap();
        assert_eq!((edns.udp_payload, edns.dnssec_ok), (1232, false));
        edns.options
    };
    assert_eq!(
        sent(vec![cookie, reason.clone()]),
        [ours.options[0].clone(), reason.clone()]
    );
    let long = |spare: usize| (EDE_OPTION, vec![0; usize::from(u16::MAX) - 5 - 4 - spare]);
    assert_eq!(sent(vec![long(0)]).len(), 2);
    assert_eq!(
        sent(vec![long(7), reason.clone()]),
        [ours.options[0].clone(), long(7), reason.clone()]
    );
    assert_eq!(
        sent(vec![long(6), reason]),
        [ours.options[0].clone(), long(6)],
        "OPT 에 들어가지 않는 사유가 답을 SERVFAIL 로 만듭니다"
    );
}

#[test]
fn block_rcode_reflects_actual_response() {
    assert_eq!(
        block_rcode(&BlockResponse::Refused, ApRt::A),
        ResponseCode::Refused
    );
    assert_eq!(
        block_rcode(&BlockResponse::NoData, ApRt::A),
        ResponseCode::NoError
    );
    assert_eq!(
        block_rcode(&BlockResponse::ZeroIp, ApRt::A),
        ResponseCode::NoError
    );
    assert_eq!(
        block_rcode(&BlockResponse::NxDomain, ApRt::A),
        ResponseCode::NXDomain
    );

    let custom = BlockResponse::Custom {
        v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
        v6: None,
    };
    assert_eq!(block_rcode(&custom, ApRt::A), ResponseCode::NoError);
    assert_eq!(block_rcode(&custom, ApRt::AAAA), ResponseCode::NXDomain);
    assert_eq!(block_rcode(&custom, ApRt::MX), ResponseCode::NXDomain);
}

#[test]
fn zero_block_ttl_is_preserved_in_synthesized_responses() {
    let request = Message::query(1, ApName::from_str("blocked.example").unwrap(), ApRt::A);
    let qname = request.questions[0].name.clone();

    let address = block_resp(&request, &qname, ApRt::A, BlockResponse::ZeroIp, 0);
    assert_eq!(address.answers[0].ttl, 0);

    let negative = policy_negative_resp(&request, &qname, ResponseCode::NXDomain, 0);
    assert_eq!(negative.authorities[0].ttl, 0);

    let missing_family = block_resp(
        &request,
        &qname,
        ApRt::AAAA,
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
    let request = Message::query(1, ApName::from_str("blocked.example").unwrap(), ApRt::A);
    let qname = request.questions[0].name.clone();
    for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        let negative = policy_negative_resp(&request, &qname, code, 60);
        let ApRData::Soa(soa) = &negative.authorities[0].rdata else {
            panic!("SOA");
        };
        assert_eq!(soa.mname, ApName::from_str("blocked.invalid").unwrap());
        assert_eq!(
            soa.rname,
            ApName::from_str("hostmaster.blocked.invalid").unwrap()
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

fn tsig_key(name: &str) -> tsig::TsigKey {
    let secret = b"0123456789abcdef0123456789abcdef".to_vec();
    tsig::TsigKey::new(ApName::from_str(name).unwrap(), secret).unwrap()
}

fn transfer_server(required: bool) -> (NativeServer, tsig::TsigKey) {
    let zone_text = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n";
    let zone = onetdns_authority::parse_zone(zone_text, "example.com").unwrap();
    let zones = onetdns_authority::ZoneStore::from_iter([zone]);
    let key = tsig_key("xfer-key");
    let server = server("")
        .with_xfr(
            Arc::new(SnapshotCell::new(Arc::new(zones))),
            vec!["127.0.0.0/8".parse().unwrap()],
        )
        .with_tsig(vec![key.clone()], required);
    (server, key)
}

fn transfer(rtype: ApRt) -> Message {
    Message::query(8, ApName::from_str("example.com").unwrap(), rtype)
}

fn signed(mut request: Message, key: &tsig::TsigKey, at: u64) -> (Message, Vec<u8>) {
    let mac = tsig::sign_message(&mut request, key, at, None).unwrap();
    (request, mac)
}

fn handled(server: &NativeServer, request: &Message, transport: RtTransport) -> Message {
    let raw = request.try_encode().unwrap();
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport,
        raw: Some(&raw),
        auth_identity: None,
    };
    server.handle(request, &ctx).unwrap()
}

const AXFR: ApRt = ApRt(252);
const IXFR: ApRt = ApRt(251);
const NOTAUTH: u16 = 9;

#[test]
fn a_required_tsig_refuses_unsigned_transfers() {
    let (srv, _) = transfer_server(true);
    let axfr = handled(&srv, &transfer(AXFR), RtTransport::Do53Tcp);
    assert_eq!(axfr.header.rcode, ResponseCode::Refused.0);
    let mut ixfr = transfer(IXFR);
    ixfr.authorities.push(ApRecord {
        name: ApName::from_str("example.com").unwrap(),
        rtype: ApRt::SOA,
        class: DnsClass::IN,
        ttl: 300,
        rdata: ApRData::soa(onetdns_proto::Soa {
            mname: ApName::from_str("ns1.example.com").unwrap(),
            rname: ApName::from_str("admin.example.com").unwrap(),
            serial: 1,
            refresh: 300,
            retry: 60,
            expire: 86400,
            minimum: 60,
        }),
    });
    let ixfr = handled(&srv, &ixfr, RtTransport::Do53Udp);
    assert_eq!(
        ixfr.header.rcode,
        ResponseCode::Refused.0,
        "UDP IXFR도 필수 TSIG를 우회할 수 없습니다"
    );
}

#[test]
fn every_answer_to_a_signed_request_is_signed() {
    let (srv, key) = transfer_server(true);
    for request in [transfer(AXFR), q("ordinary.example")] {
        let now = onetdns_core::unix_now();
        let (request, mac) = signed(request, &key, now);
        let answer = handled(&srv, &request, RtTransport::Do53Tcp);
        assert_eq!(answer.header.rcode, ResponseCode::NoError.0);
        let transferred = answer.answers.iter().any(|r| r.rtype == RecordType::SOA);
        assert_eq!(transferred, request.questions[0].qtype == AXFR);
        tsig::verify_message(&answer, &key, now, Some(&mac)).expect("응답 TSIG 검증");
    }
}

#[test]
fn a_rejected_tsig_tells_why_without_a_signature() {
    let (srv, key) = transfer_server(true);
    let now = onetdns_core::unix_now();
    let forged = tsig::TsigKey::new(key.name.clone(), b"wrong-wrong-wrong!".to_vec()).unwrap();
    let mut unsupported = signed(transfer(AXFR), &key, now).0;
    let ApRData::Unknown(250, raw) = &mut unsupported.additionals.last_mut().unwrap().rdata else {
        panic!("TSIG RDATA가 아닙니다");
    };
    let algorithm = raw
        .windows(b"hmac-sha256".len())
        .position(|window| window == b"hmac-sha256")
        .expect("알고리즘 이름");
    raw[algorithm..algorithm + b"hmac-sha512".len()].copy_from_slice(b"hmac-sha512");
    let by = |key: &tsig::TsigKey, at| signed(transfer(AXFR), key, at).0;
    for (request, code, key_name, algorithm) in [
        (
            by(&forged, now),
            tsig::TSIG_ERROR_BADSIG,
            "xfer-key",
            "hmac-sha256",
        ),
        (
            by(&forged, now - 301),
            tsig::TSIG_ERROR_BADSIG,
            "xfer-key",
            "hmac-sha256",
        ),
        (
            by(&tsig_key("unknown-key"), now),
            tsig::TSIG_ERROR_BADKEY,
            "unknown-key",
            "hmac-sha256",
        ),
        (
            unsupported,
            tsig::TSIG_ERROR_BADKEY,
            "xfer-key",
            "hmac-sha512",
        ),
    ] {
        let answer = handled(&srv, &request, RtTransport::Do53Tcp);
        assert_eq!(answer.header.rcode, NOTAUTH);
        let last = answer.additionals.last().map(|record| record.rtype);
        assert_eq!(last, Some(ApRt(250)), "오류를 알릴 TSIG 레코드가 없습니다");
        let error = tsig::response_data(&answer).unwrap();
        assert_eq!(error.error(), code);
        assert_eq!(error.key_name().to_ascii_lower(), key_name);
        assert_eq!(error.algorithm().to_ascii_lower(), algorithm);
        assert!(error.mac().is_empty(), "확인하지 못한 키로 서명했습니다");
        assert!(error.other().is_empty());
    }
}

#[test]
fn a_tsig_from_another_time_is_told_this_servers_clock() {
    let (srv, key) = transfer_server(true);
    let client_time = onetdns_core::unix_now().saturating_sub(301);
    let (expired, mac) = signed(transfer(AXFR), &key, client_time);
    let resp = handled(&srv, &expired, RtTransport::Do53Tcp);
    assert_eq!(resp.header.rcode, NOTAUTH);
    let last = resp.additionals.last().map(|record| record.rtype);
    assert_eq!(last, Some(ApRt(250)));
    let error = tsig::response_data(&resp).expect("BADTIME TSIG");
    assert_eq!(error.error(), tsig::TSIG_ERROR_BADTIME);
    assert_eq!(error.time_signed(), client_time);
    assert_eq!(error.fudge(), 300);
    assert_eq!(error.other().len(), 6);
    assert_eq!(error.mac().len(), 32, "BADTIME 오류는 서명해야 합니다");
    let server_time = error
        .other()
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    assert!(onetdns_core::unix_now().abs_diff(server_time) <= 1);
    assert_eq!(
        tsig::verify_message(&resp, &key, client_time, Some(&mac)).unwrap_err(),
        tsig::TsigError::BadTime {
            peer: server_time,
            local: client_time
        },
        "MAC 이 맞는 BADTIME 응답은 서버의 시각을 알립니다"
    );
}

#[test]
fn malformed_tsig_layout_cannot_fall_back_to_unsigned_axfr() {
    let (srv, key) = transfer_server(false);
    let (mut request, _) = signed(transfer(AXFR), &key, onetdns_core::unix_now());
    request.additionals.push(ApRecord {
        name: ApName::from_str("padding.example.com").unwrap(),
        rtype: ApRt(65_000),
        class: DnsClass::IN,
        ttl: 0,
        rdata: ApRData::Unknown(65_000, Vec::new()),
    });
    let response = handled(&srv, &request, RtTransport::Do53Tcp);
    assert_eq!(
        response.header.rcode,
        ResponseCode::FormErr.0,
        "마지막 RR이 아닌 TSIG는 unsigned AXFR로 강등하지 않습니다"
    );
}

#[test]
fn axfr_multi_envelope_tsig_chain_verifies() {
    let store = big_zone_store(2000);
    let key = tsig_key("xfer-key");
    let srv = server("")
        .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], true);

    let mut signed = Message::query(8, ApName::from_str("big.test").unwrap(), ApRt(252));
    let req_mac = tsig::sign_message(&mut signed, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = signed.try_encode().unwrap();
    let tcp_raw = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: Some(wire.as_slice()),
        auth_identity: None,
    };
    let mut wires = Vec::new();
    assert!(srv.send_transfer(&signed, &tcp_raw, &mut |wire| {
        wires.push(wire.to_vec());
        true
    }));
    assert!(wires.len() > 1, "다중 envelope: {}", wires.len());
    let mut prev = req_mac;
    for (index, wire) in wires.iter().enumerate() {
        let (stripped, mac) = if index == 0 {
            tsig::verify_wire(wire, &key, onetdns_core::unix_now(), Some(&prev))
        } else {
            tsig::verify_wire_subsequent(wire, &key, onetdns_core::unix_now(), &prev)
        }
        .unwrap_or_else(|error| {
            panic!("{index}번째 전송 메시지의 TSIG 검증에 실패했습니다: {error:?}")
        });
        let message = Message::parse(&stripped).unwrap();
        assert_eq!(message.questions.len(), usize::from(index == 0));
        prev = mac;
    }
}

fn minimal_responses() -> NativeFeatures {
    let mut chains = Chains::default();
    chains.minimal_responses = true;
    NativeFeatures {
        chains: Arc::new(chains),
        ..NativeFeatures::default()
    }
}

#[test]
fn postprocess_minimal_responses_and_padding() {
    let mut f = NativeFeatures {
        padding_block: 128,
        ..minimal_responses()
    };

    let mut msg = Message::query(9, ApName::from_str("x.test").unwrap(), RecordType::A);
    msg.header.response = true;
    msg.answers.push(ApRecord::new(
        ApName::from_str("x.test").unwrap(),
        60,
        ApRData::A(Ipv4Addr::new(1, 2, 3, 4)),
    ));
    msg.authorities.push(ApRecord::new(
        ApName::from_str("ns.test").unwrap(),
        60,
        ApRData::A(Ipv4Addr::new(9, 9, 9, 9)),
    ));
    msg.additionals
        .push(Edns::default().try_to_record().unwrap());

    let mut req = Message::query(9, ApName::from_str("x.test").unwrap(), RecordType::A);
    let mut e = Edns::default();
    e.options.push((onetdns_proto::EDNS_PADDING, vec![]));
    req.additionals.push(e.try_to_record().unwrap());

    postprocess(&f, &mut msg, &req);
    assert!(
        msg.authorities.is_empty(),
        "minimal-responses가 권한 섹션 제거"
    );
    assert_eq!(
        msg.try_encode().unwrap().len() % 128,
        0,
        "padding으로 block 배수 정렬"
    );

    let mut msg2 = Message::query(9, ApName::from_str("x.test").unwrap(), RecordType::A);
    msg2.header.response = true;
    msg2.additionals
        .push(Edns::default().try_to_record().unwrap());
    let plain = Message::query(9, ApName::from_str("x.test").unwrap(), RecordType::A);
    f.chains = Arc::default();
    let before = msg2.try_encode().unwrap().len();
    postprocess(&f, &mut msg2, &plain);
    assert_eq!(
        msg2.try_encode().unwrap().len(),
        before,
        "padding 미요청 시 변화 없음"
    );
}

#[test]
fn minimal_responses_keep_what_the_answer_needs() {
    let f = minimal_responses();
    let name = |text: &str| ApName::from_str(text).unwrap();
    let request = Message::query(9, name("x.test"), ApRt::A);
    let response = |answer: ApRData, authorities: Vec<ApRData>| {
        let mut msg = request.clone();
        msg.header.response = true;
        msg.answers.push(ApRecord::new(name("x.test"), 60, answer));
        for rdata in authorities {
            msg.authorities.push(ApRecord::new(name("test"), 60, rdata));
        }
        msg
    };
    let soa = ApRData::soa(onetdns_proto::Soa {
        mname: name("ns.test"),
        rname: name("admin.test"),
        serial: 1,
        refresh: 300,
        retry: 60,
        expire: 86400,
        minimum: 60,
    });
    for (authority, ends_in) in [
        (soa, "NODATA 의 SOA"),
        (ApRData::Ns(name("ns.y.test")), "위임의 NS"),
    ] {
        let mut alias = response(ApRData::Cname(name("y.test")), vec![authority]);
        postprocess(&f, &mut alias, &request);
        assert_eq!(
            alias.authorities.len(),
            1,
            "별칭 뒤 {ends_in} 를 지웠습니다"
        );
    }

    let covering =
        |covered: ApRt| ApRData::Unknown(ApRt::RRSIG.0, covered.0.to_be_bytes().to_vec());
    let mut wildcard = response(
        ApRData::A(Ipv4Addr::new(192, 0, 2, 1)),
        vec![
            ApRData::Unknown(ApRt::NSEC.0, vec![0]),
            covering(ApRt::NSEC),
            ApRData::Ns(name("ns.test")),
            covering(ApRt::NS),
        ],
    );
    postprocess(&f, &mut wildcard, &request);
    let kept: Vec<_> = wildcard.authorities.iter().map(is_denial_proof).collect();
    assert_eq!(kept, [true, true], "와일드카드 답의 증명만 남겨야 합니다");
}

#[test]
fn dns64_synthesis_caps_ttl_with_negative_soa() {
    let owner = ApName::from_str("v4only.test").unwrap();
    let answers = vec![ApRecord::new(
        owner.clone(),
        300,
        ApRData::A(Ipv4Addr::new(192, 0, 2, 10)),
    )];
    let mut prefix = [0u8; 16];
    prefix[..4].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
    let synthesized = synthesize_dns64(&answers, &prefix, Some(45));
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].ttl, 45);
    assert!(matches!(&synthesized[0].rdata, ApRData::Aaaa(_)));
}

#[test]
fn wire_store_does_not_leak_client_specific_cname_block() {
    struct CloakedAnswer;
    impl Resolver for CloakedAnswer {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut response = base_response(request);
            let name = request.questions.first().unwrap().name.clone();
            let tracker = ApName::from_str("tracker.evil.example").unwrap();
            response
                .answers
                .push(ApRecord::new(name, 300, ApRData::Cname(tracker.clone())));
            response.answers.push(ApRecord::new(
                tracker,
                300,
                ApRData::A(Ipv4Addr::new(203, 0, 113, 9)),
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
        crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let server = NativeServer::over(shared_filter(SnapshotCell::from_pointee(engine)), layer, 60);

    let packet = Message::query(
        0x21,
        ApName::from_str("cdn.publisher.example").unwrap(),
        ApRt::A,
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
            .any(|r| matches!(&r.rdata, ApRData::A(ip) if ip.is_unspecified())),
        "차단 대상 클라이언트는 동기 경로에서 0.0.0.0을 받는다"
    );
    assert!(
        server
            .handle(&request, &ctx())
            .expect("동기 경로 응답")
            .answers
            .iter()
            .any(|r| matches!(&r.rdata, ApRData::A(ip) if *ip == Ipv4Addr::new(203, 0, 113, 9))),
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
        crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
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
        assert!(is_private_rdata(&ApRData::A(address)), "{address}");
    }
    assert!(!is_private_rdata(&ApRData::A(Ipv4Addr::new(8, 8, 8, 8))));

    let mapped_loopback = "::ffff:127.0.0.1".parse().unwrap();
    let documentation = "2001:db8::1".parse().unwrap();
    let public = "2606:4700:4700::1111".parse().unwrap();
    assert!(is_private_rdata(&ApRData::Aaaa(mapped_loopback)));
    assert!(is_private_rdata(&ApRData::Aaaa(documentation)));
    assert!(!is_private_rdata(&ApRData::Aaaa(public)));

    let mapped_hint = ApRData::Https {
        priority: 1,
        target: ApName::root(),
        params: vec![(6, Box::from(mapped_loopback.octets()))].into_boxed_slice(),
    };
    assert!(is_private_rdata(&mapped_hint));
}

#[test]
fn rebind_filter_removes_private_data_from_every_dns_section() {
    let owner = ApName::from_str("mail.example").unwrap();
    let mut response = Message::default();
    response.answers.push(ApRecord::new(
        owner.clone(),
        60,
        ApRData::Mx {
            preference: 10,
            exchange: owner.clone(),
        },
    ));
    response.authorities.push(ApRecord::new(
        owner.clone(),
        60,
        ApRData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));
    response.additionals.push(ApRecord::new(
        owner,
        60,
        ApRData::Aaaa("::ffff:127.0.0.1".parse().unwrap()),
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
    assert_eq!(response.additionals[0].rtype, ApRt::OPT);
}
