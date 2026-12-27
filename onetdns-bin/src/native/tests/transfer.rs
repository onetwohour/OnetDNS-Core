//! Zone transfer answers and the EDNS of the requests they answer.

use super::*;
use onetdns_dnssec::tsig;

fn with_edns(mut request: Message, version: u8) -> Message {
    let mut edns = Edns::default();
    edns.version = version;
    request.additionals.push(edns.try_to_record().unwrap());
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

/// Whether only the first of several messages carries an OPT.
fn opt_in_first_only(messages: &[Message]) -> bool {
    let carried: Vec<bool> = messages.iter().map(|m| m.opt().is_some()).collect();
    carried.len() > 1 && carried[0] && !carried[1..].contains(&true)
}

#[test]
/// RFC 5936: the first message of a transfer answers the request's OPT, whichever path builds it,
/// and TSIG signs it with the OPT in place.
fn the_first_message_of_a_transfer_answers_the_request_opt() {
    let key = tsig::TsigKey::new(
        ApName::from_str("xfr-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let store = big_zone_store(2000);
    let srv = server("")
        .with_xfr(store.clone(), vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], false);
    let origin = ApName::from_str("big.test").unwrap();
    let axfr = Message::query(7, origin.clone(), ApRt(252));
    let tcp = over(RtTransport::Do53Tcp, None);

    let built = srv.handle_multi(&with_edns(axfr.clone(), 0), &tcp).unwrap();
    assert!(opt_in_first_only(&built), "만들어 보내는 전송");
    let plain = srv.handle_multi(&axfr, &tcp).unwrap();
    assert!(
        plain.iter().all(|m| m.opt().is_none()),
        "OPT 없는 요청에는 OPT 를 싣지 않습니다"
    );

    let mut signed = with_edns(axfr, 0);
    let request_mac =
        tsig::sign_message(&mut signed, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = signed.try_encode().unwrap();
    let mut writer = onetdns_proto::Writer::new();
    let mut cached = Vec::new();
    let sent = srv.handle_preencoded_stream(
        &signed,
        &over(RtTransport::Do53Tcp, Some(&wire)),
        &mut writer,
        &mut |wire| {
            cached.push(Message::parse(wire).unwrap());
            true
        },
    );
    assert_eq!(
        sent,
        Some(true),
        "대조군이 무효입니다: 미리 만든 전송이 답하지 않았습니다"
    );
    assert!(opt_in_first_only(&cached), "미리 만든 전송");
    tsig::verify_message(
        &cached[0],
        &key,
        onetdns_core::unix_now(),
        Some(&request_mac),
    )
    .expect("OPT 를 넣은 첫 메시지의 서명이 맞아야 합니다");

    let mut ixfr = with_edns(Message::query(9, origin.clone(), ApRt(251)), 0);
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
        answer.opt().is_some(),
        "UDP 로 받은 IXFR 의 답도 OPT 를 싣습니다"
    );
}

#[test]
/// RFC 6891: a transfer asked with an EDNS version this server does not speak gets BADVERS, not the
/// zone.
fn a_transfer_with_an_unknown_edns_version_gets_badvers() {
    let srv = server("").with_xfr(big_zone_store(10), vec!["127.0.0.0/8".parse().unwrap()]);
    let request = with_edns(
        Message::query(7, ApName::from_str("big.test").unwrap(), ApRt(252)),
        1,
    );
    let tcp = over(RtTransport::Do53Tcp, None);
    let mut writer = onetdns_proto::Writer::new();
    assert_eq!(
        srv.handle_preencoded_stream(&request, &tcp, &mut writer, &mut |_| true),
        None,
        "미리 만든 전송은 이 요청에 답하지 않습니다"
    );
    let rcodes: Vec<u16> = srv
        .handle_multi(&request, &tcp)
        .unwrap()
        .iter()
        .map(|answer| {
            Message::parse(&answer.try_encode().unwrap())
                .unwrap()
                .header
                .rcode
        })
        .collect();
    assert_eq!(rcodes, [ResponseCode::BadVers.0]);
}
