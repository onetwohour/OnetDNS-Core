use super::*;

use crate::labels::MAX_NAME_LEN;
use crate::{Edns, Message, Name, RData, Reader, Record};

fn answer() -> Message {
    let name = |text: &str| Name::from_str(text).unwrap();
    let mut message = Message::query(7, name("www.example"), RecordType::A);
    message.header.response = true;
    message.answers = vec![
        Record::new(
            name("www.example"),
            300,
            RData::Cname(name("cdn.example.net")),
        ),
        Record::new(
            name("cdn.example.net"),
            60,
            RData::A("192.0.2.1".parse().unwrap()),
        ),
    ];
    message.edns = Some(Edns::default());
    message
}

#[test]
fn walking_finds_what_parsing_finds() {
    let message = answer();
    let wire = message.try_encode().unwrap();
    let parsed = Message::parse(&wire).unwrap();
    let mut pos = skip_questions(&wire).unwrap();
    for record in &parsed.answers {
        let mut owner = Reader::new(&wire);
        owner.pos = pos;
        let mut space = [0; MAX_NAME_LEN];
        assert_eq!(
            Name::read(&mut owner, &mut space).unwrap(),
            record.name.as_uncompressed_wire()
        );
        let (walked, end) = record_at(&wire, pos).unwrap();
        assert_eq!((walked.rtype, walked.ttl), (record.rtype, record.ttl));
        assert!(walked.owner.as_ptr_range().start == wire[pos..].as_ptr_range().start);
        assert!(walked.rdata.as_ptr_range().end == wire[..end].as_ptr_range().end);
        pos = end;
    }
    let (opt, end) = record_at(&wire, pos).unwrap();
    assert_eq!((opt.rtype, end), (RecordType::OPT, wire.len()));
}

#[test]
fn every_record_ages_and_nothing_else_changes() {
    for age in [0, 1, 59, 60, 61, 300, u32::MAX] {
        let mut message = answer();
        message.edns = None;
        let mut wire = message.try_encode().unwrap();
        let records = skip_questions(&wire).unwrap();
        age_ttls(&mut wire[records..], age);
        for record in &mut message.answers {
            record.ttl = record.ttl.saturating_sub(age);
        }
        assert_eq!(wire, message.try_encode().unwrap(), "{age}초");
    }
}

#[test]
fn aging_stops_where_the_message_was_cut() {
    let wire = answer().try_encode().unwrap();
    let records = skip_questions(&wire).unwrap();
    for len in records..wire.len() {
        let mut cut = wire[..len].to_vec();
        age_ttls(&mut cut[records..], 7);
        assert_eq!(cut.len(), len);
    }
}

#[test]
fn a_cut_message_ends_the_walk_everywhere() {
    let wire = answer().try_encode().unwrap();
    let records = |wire: &[u8]| {
        let mut pos = skip_questions(wire)?;
        for _ in 0..3 {
            (_, pos) = record_at(wire, pos)?;
        }
        Some(pos)
    };
    assert_eq!(records(&wire), Some(wire.len()));
    for len in 0..wire.len() {
        assert_eq!(records(&wire[..len]), None, "{len}바이트만 있는 메시지");
    }
    for reserved in 0x40..0xC0 {
        let mut name = [0; 256];
        name[0] = reserved;
        assert_eq!(skip_name(&name, 0), None, "{reserved:#x}");
    }
}

#[test]
fn a_name_that_points_nowhere_is_read_in_place() {
    let wire = b"\x03www\x07example\x00\x03cdn\xc0\x04\xc0\x00";
    let read = |pos| {
        let mut reader = Reader::new(wire);
        reader.pos = pos;
        let mut space = [0; MAX_NAME_LEN];
        let name = Name::read(&mut reader, &mut space).unwrap();
        (
            name.to_vec(),
            wire.as_ptr_range().contains(&name.as_ptr()),
            reader.pos,
        )
    };
    assert_eq!(read(0), (b"\x03www\x07example\x00".to_vec(), true, 13));
    assert_eq!(read(13), (b"\x03cdn\x07example\x00".to_vec(), false, 19));
    assert_eq!(read(19), (b"\x03www\x07example\x00".to_vec(), true, 21));
    assert_eq!(read(12), (vec![0], true, 13));
}
