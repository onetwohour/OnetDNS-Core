use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{Edns, Name, RData, Record, RecordType, ResponseCode, EMPTY_OPT_LEN};

use super::*;
use crate::testing::response_to;

#[test]
fn a_cut_answer_gives_up_its_opt_before_its_question() {
    let name = Name::from_str("question.example").unwrap();
    let request = Message::query(7, name, RecordType::A);
    let mut response = response_to(&request);
    let question = response.try_encode().unwrap().len();
    response.edns = Some(Edns::default());
    let large = RData::Unknown(16, vec![0; SERVER_UDP_MAX]);
    response.answers.push(Record::new(Name::root(), 0, large));
    let mut writer = Writer::new();
    for (limit, holds) in [
        (question + EMPTY_OPT_LEN, (true, true)),
        (question + EMPTY_OPT_LEN - 1, (true, false)),
        (question, (true, false)),
        (question - 1, (false, false)),
        (HEADER_LEN, (false, false)),
    ] {
        writer.limit_to(limit);
        let wire = encode_for(Transport::Do53Udp, &request, &response, &mut writer);
        assert!(wire.len() <= limit);
        let cut = Message::parse(wire).unwrap();
        assert!(cut.header.truncated && cut.answers.is_empty());
        assert_eq!((cut.question.is_some(), cut.edns.is_some()), holds);
        assert_eq!(writer.limit(), limit);
    }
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
    request.edns = Some(Edns {
        udp_payload: 1232,
        dnssec_ok: true,
        ..Default::default()
    });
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
    assert!(parsed.edns.is_some(), "작은 OPT 협상 정보 유지");
}

#[test]
fn a_datagram_carries_no_more_than_its_writer_takes() {
    let mut request = Message::query(9, Name::from_str("large.example").unwrap(), RecordType::A);
    let edns = Edns {
        udp_payload: 1232,
        ..Default::default()
    };
    request.edns = Some(edns);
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
        let name = request.asked().name.clone();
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
