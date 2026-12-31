use super::*;
use crate::native::testing::{
    big_zone_store, ctx, fixed_answer_cache, negative_soa_ttl, q, server, server_over,
    shared_filter, update_features, TestLane, WireDisposition,
};
use crate::resolver::chain::Chain;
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
use onetdns_security::IpAcl;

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
            features.lanes.wire = true;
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

#[test]
#[expect(clippy::too_many_lines)]
fn axfr_tsig_signed_roundtrip_and_required_mode() {
    let zone_text = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n";
    let zone = onetdns_authority::parse_zone(zone_text, "example.com").unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([zone]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zs)));
    let key = tsig::TsigKey::new(
        ApName::from_str("xfer-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let srv = server("")
        .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], true);
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };

    let unsigned = Message::query(7, ApName::from_str("example.com").unwrap(), ApRt(252));
    let resp = srv.handle(&unsigned, &tcp).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::Refused.0, "비서명 거부");

    let mut signed = Message::query(8, ApName::from_str("example.com").unwrap(), ApRt(252));
    let req_mac = tsig::sign_message(&mut signed, &key, onetdns_core::unix_now(), None).unwrap();
    let signed_wire = signed.try_encode().unwrap();
    let tcp_raw = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: Some(signed_wire.as_slice()),
        auth_identity: None,
    };
    let resp = srv.handle(&signed, &tcp_raw).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(
        resp.answers.iter().any(|r| r.rtype == RecordType::SOA),
        "SOA 포함"
    );
    tsig::verify_message(&resp, &key, onetdns_core::unix_now(), Some(&req_mac))
        .expect("응답 TSIG 검증");

    let mut ordinary = q("ordinary.example");
    let ordinary_mac =
        tsig::sign_message(&mut ordinary, &key, onetdns_core::unix_now(), None).unwrap();
    let ordinary_wire = ordinary.try_encode().unwrap();
    let ordinary_ctx = RequestCtx {
        raw: Some(&ordinary_wire),
        ..tcp_raw
    };
    let ordinary_resp = srv.handle(&ordinary, &ordinary_ctx).unwrap();
    tsig::verify_message(
        &ordinary_resp,
        &key,
        onetdns_core::unix_now(),
        Some(&ordinary_mac),
    )
    .expect("일반 DNS 응답도 요청 TSIG에 연쇄 서명");

    let bad = tsig::TsigKey::new(key.name.clone(), b"wrong-wrong-wrong!".to_vec()).unwrap();
    let mut forged = Message::query(9, ApName::from_str("example.com").unwrap(), ApRt(252));
    tsig::sign_message(&mut forged, &bad, onetdns_core::unix_now(), None).unwrap();
    let forged_wire = forged.try_encode().unwrap();
    let forged_ctx = RequestCtx {
        raw: Some(&forged_wire),
        ..tcp.clone()
    };
    let resp = srv.handle(&forged, &forged_ctx).unwrap();
    assert_eq!(resp.header.rcode, 9, "BADSIG → NOTAUTH");
    assert_eq!(
        resp.additionals.last().map(|record| record.rtype),
        Some(ApRt(250)),
        "BADSIG 응답은 빈 MAC의 TSIG 오류 레코드를 포함해야 합니다"
    );
    let error = tsig::response_data(&resp).expect("BADSIG TSIG");
    assert_eq!(error.error(), tsig::TSIG_ERROR_BADSIG);
    assert!(error.mac().is_empty(), "BADSIG 오류는 서명하면 안 됩니다");
    assert!(error.other().is_empty());

    let unknown = tsig::TsigKey::new(
        ApName::from_str("unknown-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let mut unknown_request =
        Message::query(10, ApName::from_str("example.com").unwrap(), ApRt(252));
    tsig::sign_message(
        &mut unknown_request,
        &unknown,
        onetdns_core::unix_now(),
        None,
    )
    .unwrap();
    let unknown_wire = unknown_request.try_encode().unwrap();
    let unknown_ctx = RequestCtx {
        raw: Some(&unknown_wire),
        ..tcp.clone()
    };
    let resp = srv.handle(&unknown_request, &unknown_ctx).unwrap();
    assert_eq!(resp.header.rcode, 9, "BADKEY → NOTAUTH");
    assert_eq!(
        resp.additionals.last().map(|record| record.rtype),
        Some(ApRt(250)),
        "BADKEY 응답은 빈 MAC의 TSIG 오류 레코드를 포함해야 합니다"
    );
    let error = tsig::response_data(&resp).expect("BADKEY TSIG");
    assert_eq!(error.error(), tsig::TSIG_ERROR_BADKEY);
    assert_eq!(error.key_name(), &unknown.name);
    assert!(error.mac().is_empty(), "BADKEY 오류는 서명하면 안 됩니다");
    assert!(error.other().is_empty());

    let mut unsupported = Message::query(11, ApName::from_str("example.com").unwrap(), ApRt(252));
    tsig::sign_message(&mut unsupported, &key, onetdns_core::unix_now(), None).unwrap();
    let raw = match &mut unsupported.additionals.last_mut().unwrap().rdata {
        ApRData::Unknown(250, raw) => raw,
        _ => panic!("TSIG RDATA가 아닙니다"),
    };
    let algorithm = raw
        .windows(b"hmac-sha256".len())
        .position(|window| window == b"hmac-sha256")
        .expect("알고리즘 이름");
    raw[algorithm..algorithm + b"hmac-sha512".len()].copy_from_slice(b"hmac-sha512");
    let unsupported_wire = unsupported.try_encode().unwrap();
    let unsupported_ctx = RequestCtx {
        raw: Some(&unsupported_wire),
        ..tcp.clone()
    };
    let resp = srv.handle(&unsupported, &unsupported_ctx).unwrap();
    let error = tsig::response_data(&resp).expect("unsupported algorithm BADKEY TSIG");
    assert_eq!(error.error(), tsig::TSIG_ERROR_BADKEY);
    assert_eq!(error.algorithm().to_ascii_lower(), "hmac-sha512");
    assert!(error.mac().is_empty());

    let client_time = onetdns_core::unix_now().saturating_sub(301);
    let mut expired = Message::query(12, ApName::from_str("example.com").unwrap(), ApRt(252));
    let expired_mac = tsig::sign_message(&mut expired, &key, client_time, None).unwrap();
    let expired_wire = expired.try_encode().unwrap();
    let expired_ctx = RequestCtx {
        raw: Some(&expired_wire),
        ..tcp.clone()
    };
    let resp = srv.handle(&expired, &expired_ctx).unwrap();
    assert_eq!(resp.header.rcode, 9, "BADTIME → NOTAUTH");
    assert_eq!(
        resp.additionals.last().map(|record| record.rtype),
        Some(ApRt(250)),
        "BADTIME 응답은 서명된 TSIG 오류 레코드를 포함해야 합니다"
    );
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
        tsig::verify_message(&resp, &key, client_time, Some(&expired_mac)).unwrap_err(),
        tsig::TsigError::BadTime {
            peer: server_time,
            local: client_time
        },
        "MAC 이 맞는 BADTIME 응답은 서버의 시각을 알립니다"
    );

    let stale_bad = tsig::TsigKey::new(key.name.clone(), b"wrong-wrong-wrong!".to_vec()).unwrap();
    let mut stale_forged = Message::query(13, ApName::from_str("example.com").unwrap(), ApRt(252));
    tsig::sign_message(&mut stale_forged, &stale_bad, client_time, None).unwrap();
    let stale_forged_wire = stale_forged.try_encode().unwrap();
    let stale_forged_ctx = RequestCtx {
        raw: Some(&stale_forged_wire),
        ..tcp.clone()
    };
    let resp = srv.handle(&stale_forged, &stale_forged_ctx).unwrap();
    let error = tsig::response_data(&resp).expect("stale BADSIG TSIG");
    assert_eq!(
        error.error(),
        tsig::TSIG_ERROR_BADSIG,
        "시간보다 MAC을 먼저 검증해야 합니다"
    );
    assert!(error.mac().is_empty());

    let mut unsigned_ixfr = Message::query(14, ApName::from_str("example.com").unwrap(), ApRt(251));
    unsigned_ixfr.authorities.push(ApRecord {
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
    let udp = RequestCtx {
        transport: RtTransport::Do53Udp,
        ..tcp
    };
    let resp = srv.handle(&unsigned_ixfr, &udp).unwrap();
    assert_eq!(
        resp.header.rcode,
        ResponseCode::Refused.0,
        "UDP IXFR도 필수 TSIG를 우회할 수 없습니다"
    );
}

#[test]
fn malformed_tsig_layout_cannot_fall_back_to_unsigned_axfr() {
    let zone_text = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n";
    let zone = onetdns_authority::parse_zone(zone_text, "example.com").unwrap();
    let zones = onetdns_authority::ZoneStore::from_iter([zone]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let key = tsig::TsigKey::new(
        ApName::from_str("xfer-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let srv = server("")
        .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], false);

    let mut request = Message::query(8, ApName::from_str("example.com").unwrap(), ApRt(252));
    tsig::sign_message(&mut request, &key, onetdns_core::unix_now(), None).unwrap();
    request.additionals.push(ApRecord {
        name: ApName::from_str("padding.example.com").unwrap(),
        rtype: ApRt(65_000),
        class: DnsClass::IN,
        ttl: 0,
        rdata: ApRData::Unknown(65_000, Vec::new()),
    });
    let raw = request.try_encode().unwrap();
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: Some(&raw),
        auth_identity: None,
    };

    let response = srv.handle(&request, &tcp).unwrap();
    assert_eq!(
        response.header.rcode,
        ResponseCode::FormErr.0,
        "마지막 RR이 아닌 TSIG는 unsigned AXFR로 강등하지 않습니다"
    );
}

#[test]
fn axfr_multi_envelope_tsig_chain_verifies() {
    let store = big_zone_store(2000);
    let key = tsig::TsigKey::new(
        ApName::from_str("xfer-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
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
    let msgs = srv.handle_multi(&signed, &tcp_raw).expect("AXFR 응답");
    assert!(msgs.len() > 1, "다중 envelope: {}", msgs.len());

    let mut prev = req_mac.clone();
    for (i, m) in msgs.iter().enumerate() {
        let w = m.try_encode().unwrap();
        let res = if i == 0 {
            tsig::verify_wire(&w, &key, onetdns_core::unix_now(), Some(&prev))
        } else {
            tsig::verify_wire_subsequent(&w, &key, onetdns_core::unix_now(), &prev)
        };
        let (_, mac) =
            res.unwrap_or_else(|e| panic!("{i}번째 전송 메시지의 TSIG 검증에 실패했습니다: {e:?}"));
        prev = mac;
    }

    let mut writer = onetdns_proto::Writer::new();
    let mut wires = Vec::new();
    assert_eq!(
        srv.handle_preencoded_stream(&signed, &tcp_raw, &mut writer, &mut |wire| {
            wires.push(wire.to_vec());
            true
        }),
        Some(true),
        "TSIG AXFR도 캐시된 wire template을 사용합니다"
    );
    assert_eq!(wires.len(), msgs.len());
    let mut prev = req_mac;
    for (index, wire) in wires.iter().enumerate() {
        let (stripped, mac) = if index == 0 {
            tsig::verify_wire(wire, &key, onetdns_core::unix_now(), Some(&prev))
        } else {
            tsig::verify_wire_subsequent(wire, &key, onetdns_core::unix_now(), &prev)
        }
        .unwrap_or_else(|error| panic!("{index}번째 fast TSIG envelope: {error:?}"));
        let message = Message::parse(&stripped).unwrap();
        assert_eq!(message.questions.len(), usize::from(index == 0));
        prev = mac;
    }
}

fn minimal_responses() -> NativeFeatures {
    let mut chain = Chain::default();
    chain.minimal_responses = true;
    NativeFeatures {
        chain: Arc::new(chain),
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
    f.chain = Arc::default();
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
#[expect(clippy::too_many_lines)]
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
    let server = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        layer,
        60,
    );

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

    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(
            &packet,
            &blocked_ctx,
            &mut out,
            onetdns_runtime::Now::read()
        ),
        WireDisposition::Fallback,
        "클라이언트별 규칙이 있으면 공유 wire 표현을 만들지 않는다"
    );

    let mut out2 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut out2, onetdns_runtime::Now::read()),
        WireDisposition::Fallback
    );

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
        Arc::new(IpAcl::allow_all()),
        vec![],
        plain_layer,
        60,
    );
    let mut out3 = onetdns_proto::Writer::with_limit(1232);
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

    assert!(strip_private_records(&mut response));
    assert_eq!(response.answers.len(), 1, "공개 MX 의미는 유지");
    assert!(response.authorities.is_empty());
    assert_eq!(response.additionals.len(), 1, "OPT는 유지");
    assert_eq!(response.additionals[0].rtype, ApRt::OPT);
}
