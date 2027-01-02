use super::*;

use onetdns_dnssec::tsig;
use onetdns_proto::{Name, Writer, RESPONSE_PADDING_BLOCK};

fn with_edns(mut request: Message, version: u8) -> Message {
    let mut edns = Edns::default();
    edns.version = version;
    request.edns = Some(edns);
    request
}

fn over(transport: RtTransport, raw: Option<&[u8]>) -> RequestCtx<'_> {
    RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport,
        raw,
        auth_identity: None,
    }
}

fn opt_and_question_in_first_only(messages: &[Message]) -> bool {
    let whole = |m: &Message| m.edns.is_some() && m.question.is_some();
    let bare = |m: &Message| m.edns.is_none() && m.question.is_none();
    messages.len() > 1 && whole(&messages[0]) && messages[1..].iter().all(bare)
}

#[test]
fn the_first_message_of_a_transfer_answers_the_request_opt() {
    let key = tsig::TsigKey::new(
        Name::from_str("xfr-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let store = big_zone_store(2000);
    let srv = server("")
        .with_xfr(store.clone(), vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], false);
    let origin = Name::from_str("big.test").unwrap();
    let axfr = Message::query(7, origin.clone(), RecordType(252));
    let tcp = over(RtTransport::Do53Tcp, None);

    let built = srv.handle_multi(&with_edns(axfr.clone(), 0), &tcp).unwrap();
    assert!(opt_and_question_in_first_only(&built), "서명하지 않은 전송");
    let plain = srv.handle_multi(&axfr, &tcp).unwrap();
    assert!(
        plain.iter().all(|m| m.edns.is_none()),
        "OPT 없는 요청에는 OPT 를 싣지 않습니다"
    );

    let mut signed = with_edns(axfr, 0);
    let request_mac =
        tsig::sign_message(&mut signed, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = signed.try_encode().unwrap();
    let sent = srv
        .handle_multi(&signed, &over(RtTransport::Do53Tcp, Some(&wire)))
        .unwrap();
    assert!(opt_and_question_in_first_only(&sent), "서명한 전송");
    tsig::verify_message(&sent[0], &key, onetdns_core::unix_now(), Some(&request_mac))
        .expect("OPT 를 넣은 첫 메시지의 서명이 맞아야 합니다");

    let mut ixfr = with_edns(Message::query(9, origin.clone(), RecordType(251)), 0);
    ixfr.authorities
        .push(store.load().zone_exact(&origin).unwrap().soa_record());
    let answer = srv
        .handle(&ixfr, &over(RtTransport::Do53Udp, None))
        .unwrap();
    assert_eq!(
        answer.answers.len(),
        1,
        "대조군이 무효입니다: 최신 serial 의 IXFR 은 SOA 하나를 받습니다"
    );
    assert!(
        answer.edns.is_some(),
        "UDP 로 받은 IXFR 의 답도 OPT 를 싣습니다"
    );
}

#[test]
fn a_record_that_leaves_no_room_for_a_signature_ends_the_transfer() {
    let key = tsig::TsigKey::new(
        Name::from_str("xfr-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let origin = Name::from_str("big.test").unwrap();
    let with_record_of = |length: usize| {
        let store = big_zone_store(1);
        let zone = store.load().zone_exact(&origin).unwrap().clone();
        let mut records = zone.axfr_records();
        let last = records.pop().unwrap();
        records.push(Record {
            rtype: RecordType(65280),
            rdata: RData::Unknown(65280, vec![0; length]),
            ..last.clone()
        });
        records.push(last);
        let zone = onetdns_authority::Zone::from_records(records).unwrap();
        store.store(Arc::new([zone].into_iter().collect()));
        server("")
            .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()])
            .with_tsig(vec![key.clone()], false)
    };
    let axfr = Message::query(7, origin.clone(), RecordType(252));
    let mut signed = axfr.clone();
    tsig::sign_message(&mut signed, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = signed.try_encode().unwrap();
    let tcp = over(RtTransport::Do53Tcp, Some(&wire));

    let sendable = with_record_of(65_450);
    let whole = sendable
        .handle_multi(&axfr, &over(RtTransport::Do53Tcp, None))
        .unwrap();
    let mut sent = 0;
    let ended = sendable.send_transfer(&signed, &tcp, &mut |_| {
        sent += 1;
        true
    });
    assert_eq!((ended, sent), (false, whole.len() - 2));

    let too_long = with_record_of(65_510);
    assert!(too_long.handle_multi(&signed, &tcp).is_none());
}

#[test]
fn the_first_message_of_a_transfer_leaves_room_for_its_opt() {
    let origin = Name::from_str("big.test").unwrap();
    let transfer = |grown: usize, request: &Message| {
        let store = big_zone_store(1);
        let mut records = store.load().zone_exact(&origin).unwrap().axfr_records();
        records.pop();
        records.extend((0..200).map(|index| {
            let owner = Name::from_str(&format!("r{index:03}.big.test")).unwrap();
            let length = if index == 0 { 500 + grown } else { 500 };
            Record::new(owner, 60, RData::Unknown(65280, vec![0; length]))
        }));
        let zone = onetdns_authority::Zone::from_records(records).unwrap();
        store.store(Arc::new([zone].into_iter().collect()));
        let srv = server("").with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()]);
        let mut lengths = Vec::new();
        let whole = srv.send_transfer(request, &over(RtTransport::Do53Tcp, None), &mut |wire| {
            lengths.push(wire.len());
            true
        });
        assert!(whole, "전송이 도중에 끝났습니다");
        lengths
    };
    let plain = Message::query(7, origin.clone(), RecordType(252));
    // An owner written in full takes 8 bytes more than one that points at the question.
    let full = 65_535 - 8;
    let left = full - transfer(0, &plain)[0];
    assert_eq!(transfer(left, &plain)[0], full);
    let with_opt = transfer(left, &with_edns(plain, 0));
    assert!(with_opt.iter().all(|&length| length <= 65_535));
}

#[test]
fn a_padded_transfer_leaves_room_for_its_signature_whatever_a_message_holds() {
    let key = tsig::TsigKey::new(
        Name::from_str("xfr-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let origin = Name::from_str("big.test").unwrap();
    let srv = server("")
        .with_xfr(big_zone_store(40), vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], false);
    for longest in 3 * RESPONSE_PADDING_BLOCK..4 * RESPONSE_PADDING_BLOCK {
        let mut request = Message::query(longest, origin.clone(), RecordType(252));
        request.edns.insert(Edns::default()).pad_to = 1;
        tsig::sign_message(&mut request, &key, onetdns_core::unix_now(), None).unwrap();
        let packet = request.try_encode().unwrap();
        let dot = over(RtTransport::DoT, Some(&packet));
        let mut out = Writer::with_limit(longest.into());
        let mut sent = 0;
        let whole = srv.transfer(&packet, &dot, Instant::now(), &mut out, &mut |_| {
            sent += 1;
            true
        });
        assert!(
            whole && sent > 1,
            "{longest}바이트까지 {sent}개를 보냈습니다"
        );
    }
}

#[test]
fn a_transfer_with_an_unknown_edns_version_gets_badvers() {
    let srv = server("").with_xfr(big_zone_store(10), vec!["127.0.0.0/8".parse().unwrap()]);
    let request = with_edns(
        Message::query(7, Name::from_str("big.test").unwrap(), RecordType(252)),
        1,
    );
    let tcp = over(RtTransport::Do53Tcp, None);
    let rcodes: Vec<u16> = srv
        .handle_multi(&request, &tcp)
        .unwrap()
        .iter()
        .map(|answer| answer.header.rcode)
        .collect();
    assert_eq!(rcodes, [ResponseCode::BadVers.0]);
}

#[test]
fn a_transfer_message_ends_only_where_the_next_record_does_not_fit() {
    let key = tsig::TsigKey::new(
        Name::from_str("xfr-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let origin = Name::from_str("big.test").unwrap();
    let store = big_zone_store(1);
    let mut records = store.load().zone_exact(&origin).unwrap().axfr_records();
    records.pop();
    let sized = |index: u16| {
        let owner = Name::from_str(&format!("r{index}.big.test")).unwrap();
        Record::new(
            owner,
            60,
            RData::Unknown(65280, vec![0; 500 + usize::from(index)]),
        )
    };
    records.extend((0..600).map(sized));
    let zone = onetdns_authority::Zone::from_records(records).unwrap();
    let lengths: Vec<usize> = zone.axfr().map(|record| record.wire_bytes()).collect();
    store.store(Arc::new([zone].into_iter().collect()));
    let srv = server("")
        .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], false);

    let plain = with_edns(Message::query(7, origin, RecordType(252)), 0);
    let mut signed = plain.clone();
    tsig::sign_message(&mut signed, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = signed.try_encode().unwrap();
    for (request, raw, signature) in [
        (&plain, None, 0),
        (&signed, Some(&wire[..]), tsig::MAX_REQUEST_TSIG_LEN),
    ] {
        let (mut sent, mut at) = (0, 0);
        let whole = srv.send_transfer(request, &over(RtTransport::Do53Tcp, raw), &mut |wire| {
            assert!(wire.len() <= 65_535);
            at += Message::parse(wire).unwrap().answers.len();
            if let Some(next) = lengths.get(at) {
                assert!(
                    wire.len() + next + signature > 65_535,
                    "{}바이트 메시지에 {next}바이트 레코드가 더 들어갑니다",
                    wire.len()
                );
            }
            sent += 1;
            true
        });
        assert!(whole && sent > 2 && at == lengths.len());
    }
}
