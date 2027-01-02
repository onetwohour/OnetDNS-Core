use std::sync::Arc;

use onetdns_core::poll::Poller;
use onetdns_core::SnapshotCell;
use onetdns_dnssec::tsig::{self, sign_message, verify_wire_detailed, TsigKey, WireVerification};
use onetdns_proto::{
    DnsClass, Message, Name, RData, Record, RecordType, ResponseCode, Writer,
    RESPONSE_PADDING_BLOCK,
};
use onetdns_resolver::testing::q;
use onetdns_runtime::{LaneDisposition, RequestCtx, Transport, Transport as RtTransport};

use super::{unix_now, write_signed, SeenSignatures, SignatureUse};
use crate::edns::parse_request;
use crate::testing::{big_zone_store, ctx, server, TestLane};
use crate::NativeServer;

const AXFR: RecordType = RecordType(252);
const IXFR: RecordType = RecordType(251);
const NOTAUTH: u16 = 9;

#[test]
fn an_answer_with_no_room_for_its_signature_is_not_sent() {
    let key = TsigKey::new(Name::from_str("k").unwrap(), vec![7; 32]).unwrap();
    let mut request = Message::query(7, Name::from_str("a.example").unwrap(), RecordType::A);
    sign_message(&mut request, &key, unix_now(), None).unwrap();
    let wire = request.try_encode().unwrap();
    let verified = verify_wire_detailed(&wire, &key, unix_now(), None);
    let Ok(WireVerification::Valid { tsig, .. }) = verified else {
        panic!("방금 서명한 요청입니다");
    };
    let signature = key.signature_bytes();
    let signer = (Arc::new(key), tsig);
    let mut answer = request.clone();
    answer.additionals.clear();
    answer.header.response = true;
    let mut writer = Writer::new();
    for room in [0, 1, 11, 12, 100] {
        writer.limit_to(signature + room);
        let signed = write_signed(Transport::Do53Tcp, &request, &answer, &signer, &mut writer);
        assert_eq!(signed.is_empty(), room < 12, "{room}");
        assert!(signed.len() <= signature + room, "{room}");
    }
}

#[test]
fn a_signature_stays_refused_until_it_expires() {
    let mut seen = SeenSignatures::with_cap(4);
    assert_eq!(seen.note(b"first", 100, 40), SignatureUse::First);
    assert_eq!(
        seen.note(b"first", 100, 100),
        SignatureUse::Replayed,
        "유효 시간의 마지막 초에 다시 쓴 서명을 받았습니다"
    );
    assert_eq!(seen.note(b"other", 100, 100), SignatureUse::First);
    assert_eq!(
        seen.note(b"first", 100, 101),
        SignatureUse::First,
        "끝난 서명을 잊지 않았습니다"
    );
}

#[test]
fn a_full_record_turns_new_signatures_away_and_forgets_none() {
    let mut seen = SeenSignatures::with_cap(2);
    assert_eq!(seen.note(b"soon", 100, 0), SignatureUse::First);
    assert_eq!(seen.note(b"late", 200, 0), SignatureUse::First);
    assert_eq!(
        seen.note(b"new", 300, 50),
        SignatureUse::NoRoom,
        "다 찬 기록이 새 서명을 받았습니다"
    );
    assert_eq!(
        seen.note(b"soon", 100, 50),
        SignatureUse::Replayed,
        "자리를 내려고 아직 유효한 서명을 잊었습니다"
    );
    assert_eq!(
        seen.note(b"new", 300, 101),
        SignatureUse::First,
        "끝난 서명의 자리를 새 서명에 내주지 않았습니다"
    );
    assert_eq!(seen.note(b"late", 200, 101), SignatureUse::Replayed);
}

fn tsig_key(name: &str) -> tsig::TsigKey {
    let secret = b"0123456789abcdef0123456789abcdef".to_vec();
    tsig::TsigKey::new(Name::from_str(name).unwrap(), secret).unwrap()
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

fn transfer(rtype: RecordType) -> Message {
    Message::query(8, Name::from_str("example.com").unwrap(), rtype)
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
    let request = parse_request(&raw, transport).unwrap();
    server.handle(&request, &ctx).unwrap()
}

#[test]
fn a_required_tsig_refuses_unsigned_transfers() {
    let (srv, _) = transfer_server(true);
    let axfr = handled(&srv, &transfer(AXFR), RtTransport::Do53Tcp);
    assert_eq!(axfr.header.rcode, ResponseCode::Refused.0);
    let mut ixfr = transfer(IXFR);
    ixfr.authorities.push(Record {
        name: Name::from_str("example.com").unwrap(),
        rtype: RecordType::SOA,
        class: DnsClass::IN,
        ttl: 300,
        rdata: RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns1.example.com").unwrap(),
            rname: Name::from_str("admin.example.com").unwrap(),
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
    let primary = Name::from_str("primary.example").unwrap();
    let source = (primary.clone(), "127.0.0.1".parse().unwrap(), None);
    let srv = srv.with_notify_secondaries(vec![source], Arc::default());
    let mut notify = Message::query(8, primary, RecordType::SOA);
    notify.header.opcode = 4;
    for mut request in [transfer(AXFR), q("ordinary.example"), notify] {
        request.edns.get_or_insert_default().pad_to = 1;
        let now = onetdns_core::unix_now();
        let (request, mac) = signed(request, &key, now);
        let packet = request.try_encode().unwrap();
        let ctx = RequestCtx {
            transport: RtTransport::DoT,
            raw: Some(&packet),
            ..ctx()
        };
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&srv, &poller);
        let transfers = lane.submit_packet(&packet, &ctx) == LaneDisposition::Transfer;
        if transfers {
            srv.send_transfer(&request, &ctx, &mut |wire| {
                lane.out.last = wire.to_vec();
                true
            });
        }
        lane.finish();
        let (unsigned, _) =
            tsig::verify_wire(&lane.out.last, &key, now, Some(&mac)).expect("응답 TSIG 검증");
        assert_eq!(unsigned.len() % usize::from(RESPONSE_PADDING_BLOCK), 0);
        let answer = Message::parse(&unsigned).unwrap();
        assert_eq!(answer.header.rcode, ResponseCode::NoError.0);
        assert_eq!(answer.edns.as_ref().map(|edns| edns.pad_to), Some(1));
        let transferred = answer.answers.iter().any(|r| r.rtype == RecordType::SOA);
        assert_eq!(transferred, transfers);
    }
}

#[test]
fn a_rejected_tsig_tells_why_without_a_signature() {
    let (srv, key) = transfer_server(true);
    let now = onetdns_core::unix_now();
    let forged = tsig::TsigKey::new(key.name.clone(), b"wrong-wrong-wrong!".to_vec()).unwrap();
    let mut unsupported = signed(transfer(AXFR), &key, now).0;
    let RData::Unknown(250, raw) = &mut unsupported.additionals.last_mut().unwrap().rdata else {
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
        assert_eq!(
            last,
            Some(RecordType(250)),
            "오류를 알릴 TSIG 레코드가 없습니다"
        );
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
    assert_eq!(last, Some(RecordType(250)));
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
    request.additionals.push(Record {
        name: Name::from_str("padding.example.com").unwrap(),
        rtype: RecordType(65_000),
        class: DnsClass::IN,
        ttl: 0,
        rdata: RData::Unknown(65_000, Vec::new()),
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

    let mut signed = Message::query(8, Name::from_str("big.test").unwrap(), RecordType(252));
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
        assert_eq!(message.question.is_some(), index == 0);
        prev = mac;
    }
}
