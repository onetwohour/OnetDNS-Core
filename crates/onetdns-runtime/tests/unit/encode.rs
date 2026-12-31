use onetdns_proto::{Edns, Name, Question, RData, Record, RecordType, ResponseCode};

use super::*;
use crate::testing::response_to;

#[test]
fn truncated_response_never_exceeds_negotiated_udp_limit() {
    let mut request = Message::default();
    request.header.id = 7;
    for index in 0..40 {
        request.questions.push(Question {
            name: Name::from_str(&format!(
                "question-{index:02}-aaaaaaaaaaaaaaaa.unique-{index:02}-bbbbbbbbbbbbbbbb"
            ))
            .unwrap(),
            qtype: RecordType::A,
            qclass: onetdns_proto::DnsClass::IN,
        });
    }
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let response = response_to(&request);
    let wire = encode_for(Transport::Do53Udp, &request, &response, &mut writer);

    assert!(wire.len() <= 512);
    let parsed = Message::parse(wire).unwrap();
    assert!(parsed.header.truncated);
    assert!(parsed.questions.is_empty(), "과대 question section 제거");
}

#[test]
fn a_response_that_fits_goes_out_whole() {
    let request = Message::query(5, Name::from_str("fits.example").unwrap(), RecordType::A);
    let response = response_to(&request);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let wire = encode_for(Transport::Do53Udp, &request, &response, &mut writer);
    assert_eq!(wire, response.try_encode().unwrap());
}

#[test]
fn truncated_response_preserves_small_opt() {
    let mut request = Message::query(9, Name::from_str("large.example").unwrap(), RecordType::A);
    request.additionals.push(
        Edns {
            udp_payload: 1232,
            dnssec_ok: true,
            ..Default::default()
        }
        .try_to_record()
        .unwrap(),
    );
    let mut response = response_to(&request);
    let large = RData::Unknown(16, vec![0; 2000]);
    response
        .additionals
        .push(Record::new(Name::root(), 0, large));
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    encode_for(Transport::Do53Udp, &request, &response, &mut writer);

    assert!(writer.buf.len() <= 1232);
    let parsed = Message::parse(&writer.buf).unwrap();
    assert!(parsed.header.truncated);
    assert!(parsed.opt().is_some(), "작은 OPT 협상 정보 유지");
}

#[test]
fn a_datagram_carries_no_more_than_its_writer_takes() {
    let mut request = Message::query(9, Name::from_str("large.example").unwrap(), RecordType::A);
    let edns = Edns {
        udp_payload: 1232,
        ..Default::default()
    };
    request.additionals.push(edns.try_to_record().unwrap());
    let mut response = response_to(&request);
    let large = RData::Unknown(16, vec![0; 900]);
    response.answers.push(Record::new(Name::root(), 0, large));
    let mut writer = Writer::new();
    for (longest, cut) in [(1232, false), (900, true)] {
        writer.limit_to(longest);
        let limit = answer_limit(Transport::Do53Udp, request.udp_size(), &writer);
        assert_eq!(limit, longest);
        let wire = encode_for(Transport::Do53Udp, &request, &response, &mut writer);
        assert!(wire.len() <= longest);
        assert_eq!(Message::parse(wire).unwrap().header.truncated, cut);
    }
}

#[test]
fn a_datagram_keeps_within_the_smallest_and_largest_sizes() {
    let writer = Writer::new();
    for (asked, limit) in [
        (None, NON_EDNS_UDP_MAX),
        (Some(0), NON_EDNS_UDP_MAX),
        (Some(1000), 1000),
        (Some(u16::MAX), SERVER_UDP_MAX),
    ] {
        assert_eq!(answer_limit(Transport::Do53Udp, asked, &writer), limit);
    }
}

#[test]
fn a_stream_takes_the_response_a_datagram_has_no_room_for() {
    let request = Message::query(6, Name::from_str("large.example").unwrap(), RecordType::A);
    let mut response = response_to(&request);
    for octet in 1..=64 {
        let address = RData::A([198, 51, 100, octet].into());
        let name = request.questions[0].name.clone();
        response.answers.push(Record::new(name, 300, address));
    }
    let mut writer = Writer::new();
    let wire = encode_for(Transport::Do53Udp, &request, &response, &mut writer);
    assert!(wire.len() <= NON_EDNS_UDP_MAX);
    assert!(Message::parse(wire).unwrap().header.truncated);

    for transport in [Transport::Do53Tcp, Transport::DnsCryptTcp] {
        let wire = encode_for(transport, &request, &response, &mut writer);
        let whole = Message::parse(wire).unwrap();
        assert!(!whole.header.truncated);
        assert_eq!(whole.answers.len(), 64);
    }
}

#[test]
fn an_answer_a_dnscrypt_packet_has_no_room_for_is_cut() {
    let request = Message::query(6, Name::from_str("large.example").unwrap(), RecordType::TXT);
    let empty = response_to(&request).try_encode().unwrap().len();
    // A record of the root name takes 11 bytes besides its data.
    let answer = |len: usize| {
        let mut response = response_to(&request);
        let data = RData::Unknown(65_280, vec![0; len - empty - 11]);
        response.answers.push(Record::new(Name::root(), 0, data));
        response
    };
    let mut writer = Writer::new();
    let longest = Transport::DnsCryptTcp.longest_stream_answer();
    for (len, cut) in [(longest, false), (longest + 1, true)] {
        writer.limit_to(longest);
        let wire = encode_for(Transport::DnsCryptTcp, &request, &answer(len), &mut writer);
        assert_eq!(wire.len() == len, !cut);
        assert_eq!(Message::parse(wire).unwrap().header.truncated, cut);
        writer.limit_to(Transport::DoT.longest_stream_answer());
        let wire = encode_for(Transport::DoT, &request, &answer(len), &mut writer);
        assert_eq!(wire.len(), len);
    }
}

#[test]
fn an_unencodable_response_goes_out_as_servfail() {
    let name = Name::from_str("invalid.example").unwrap();
    let request = Message::query(11, name, RecordType::A);
    for transport in [Transport::Do53Udp, Transport::Do53Tcp] {
        for recursion_available in [false, true] {
            let mut response = response_to(&request);
            response.header.recursion_available = recursion_available;
            response.header.rcode = 0x1fff;
            let mut writer = Writer::with_limit(SERVER_UDP_MAX);

            let wire = encode_for(transport, &request, &response, &mut writer);

            assert!(wire.len() <= NON_EDNS_UDP_MAX);
            let header = Message::parse(wire).unwrap().header;
            assert_eq!(header.id, 11);
            assert!(header.response && !header.truncated);
            assert_eq!(header.rcode, ResponseCode::ServFail.0);
            assert_eq!(
                header.recursion_available, recursion_available,
                "{transport:?}: SERVFAIL 이 RA 를 바꿨습니다"
            );
        }
    }
}
