mod robustness {
    use super::super::Message;

    #[test]
    fn parse_no_panic_on_garbage() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rng = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..5000 {
            let len = (rng() % 300) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (rng() & 0xff) as u8).collect();
            if let Ok(m) = Message::parse(&bytes) {
                let _ = m.try_encode();
            }
        }

        for b in [&b""[..], &[0u8][..], &[0u8; 11][..], &[0xff; 12][..]] {
            let _ = Message::parse(b);
        }
    }
}

mod udp_reply {
    use super::super::*;
    use crate::rdata::RData;
    use std::net::Ipv4Addr;

    fn reply_wire() -> Vec<u8> {
        let name = Name::from_str("cut.example").unwrap();
        let mut m = Message::query(7, name.clone(), RecordType::A);
        m.header.response = true;
        for i in 0..4 {
            m.answers.push(Record::new(
                name.clone(),
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, i)),
            ));
        }
        m.try_encode().unwrap()
    }

    #[test]
    fn whole_reply_is_parsed_as_is() {
        let m = Message::parse_udp_reply(&reply_wire(), None).unwrap();
        assert!(!m.header.truncated);
        assert_eq!(m.answers.len(), 4);
    }

    #[test]
    fn a_reply_shares_the_name_it_was_asked_only_if_it_echoes_it() {
        let read = |asked: &str| {
            let asked = Name::from_str(asked).unwrap();
            let reply = Message::parse_udp_reply(&reply_wire(), Some(&asked)).unwrap();
            assert_eq!(reply.asked().name.to_ascii_lower(), "cut.example");
            assert_eq!(reply.answers.len(), 4);
            reply.asked().name.shares(&asked) && reply.answers[3].name.shares(&asked)
        };
        assert!(read("cut.example"));
        for other in ["CUT.example", "cut", "cut.example.test", "."] {
            assert!(!read(other), "{other}");
        }
    }

    #[test]
    fn reply_cut_mid_record_reads_as_truncated() {
        let wire = reply_wire();
        let m = Message::parse_udp_reply(&wire[..wire.len() - 3], None).unwrap();
        assert!(m.header.truncated);
        assert_eq!(m.header.id, 7);
        assert!(m.question.is_some());
        assert!(m.answers.is_empty() && m.authorities.is_empty() && m.additionals.is_empty());
    }

    #[test]
    fn only_a_cut_reply_with_a_whole_question_counts() {
        let wire = reply_wire();
        assert!(Message::parse_udp_reply(&wire[..14], None).is_none());

        let mut query = wire.clone();
        query[2] &= 0x7f;
        assert!(Message::parse_udp_reply(&query[..wire.len() - 3], None).is_none());

        let mut unasked = wire[..14].to_vec();
        unasked[4..6].copy_from_slice(&[0, 0]);
        assert!(Message::parse_udp_reply(&unasked, None).is_none());

        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(Message::parse_udp_reply(&trailing, None).is_none());
    }
}

mod hardening {
    use super::super::*;

    enum Section {
        Answer,
        Authority,
        Additional,
    }

    fn holding(section: Section, record: Record) -> Message {
        let mut message = Message::default();
        let records = match section {
            Section::Answer => &mut message.answers,
            Section::Authority => &mut message.authorities,
            Section::Additional => &mut message.additionals,
        };
        records.push(record);
        message
    }

    #[test]
    fn rejects_count_allocation_bomb() {
        let mut wire = vec![0u8; 12];
        wire[6..12].fill(0xff);
        assert!(Message::parse(&wire).is_err());
    }

    #[test]
    fn questions_are_one_whatever_the_case_of_their_names() {
        let name = |text| Name::from_str(text).unwrap();
        let asked = Question::new(name("asked.test"), RecordType::A);
        assert_eq!(asked.qclass, DnsClass::IN);
        for (other, alike) in [
            (Question::new(name("ASKED.test"), RecordType::A), true),
            (Question::new(name("other.test"), RecordType::A), false),
            (Question::new(name("asked.test"), RecordType::AAAA), false),
            (
                Question {
                    qclass: DnsClass(3),
                    ..asked.clone()
                },
                false,
            ),
        ] {
            assert_eq!(asked.eq_ignore_case(&other), alike, "{other:?}");
        }
    }

    #[test]
    fn a_message_asks_one_question_at_most() {
        let asking = |questions: u8| {
            let mut wire = vec![0u8; 12];
            wire[5] = questions;
            for _ in 0..questions {
                wire.extend_from_slice(&[0, 0, 2, 0, 1]);
            }
            Message::parse(&wire).map(|message| message.question.is_some())
        };
        assert_eq!(asking(0), Ok(false));
        assert_eq!(asking(1), Ok(true));
        assert!(asking(2).is_err());

        let mut one_of_two = vec![0u8; 12];
        one_of_two[5] = 2;
        one_of_two.extend_from_slice(&[0, 0, 2, 0, 1]);
        assert!(Message::parse(&one_of_two).is_err());
    }

    #[test]
    fn records_that_point_to_the_name_above_share_it() {
        let [asked, other] = ["Asked.test", "other.test"].map(|name| Name::from_str(name).unwrap());
        let address = |owner: &Name| {
            let data = crate::RData::A([192, 0, 2, 1].into());
            Record::new(owner.clone(), 60, data)
        };
        let mut reply = Message::query(1, asked.clone(), RecordType::A);
        reply.header.response = true;
        let owners = [&asked, &asked, &other, &other, &asked];
        reply.answers.extend(owners.map(address));
        reply.authorities.extend([&other, &other].map(address));
        reply.additionals.extend([&asked, &other].map(address));
        let parsed = Message::parse(&reply.try_encode().unwrap()).unwrap();

        let names = |records: &[Record]| {
            let names = records.iter().map(|record| record.name.clone());
            names.collect::<Vec<_>>()
        };
        let [answers, authorities, additionals] =
            [&parsed.answers, &parsed.authorities, &parsed.additionals].map(|list| names(list));
        assert_eq!(answers, owners.map(Name::clone));
        assert_eq!(authorities, [&other, &other].map(Name::clone));
        assert_eq!(additionals, [&asked, &other].map(Name::clone));
        let same =
            |a: &Name, b: &Name| std::ptr::eq(a.as_uncompressed_wire(), b.as_uncompressed_wire());
        assert!(same(&answers[0], &parsed.asked().name));
        assert!(same(&answers[1], &answers[0]));
        assert!(same(&answers[3], &answers[2]));
        assert!(same(&authorities[1], &authorities[0]));
        assert!(same(&additionals[0], &parsed.asked().name));

        let sections = [&parsed.answers, &parsed.authorities, &parsed.additionals];
        let records: usize = sections.into_iter().flatten().map(Record::footprint).sum();
        let empty = Message::query(1, asked.clone(), RecordType::A).footprint();
        let shared = 3 * asked.heap_bytes() + 2 * other.heap_bytes();
        assert_eq!(parsed.footprint(), empty + records - shared);
    }

    #[test]
    fn a_message_full_of_small_records_parses() {
        let owner = Name::from_str("example").unwrap();
        let mut reply = Message::query(1, owner.clone(), RecordType::NS);
        reply.header.response = true;
        for _ in 0..4200 {
            reply.answers.push(Record::new(
                owner.clone(),
                60,
                crate::RData::Ns(owner.clone()),
            ));
        }
        let wire = reply.try_encode().unwrap();
        let parsed = Message::parse(&wire).expect("Refused a message full of small records");
        assert_eq!(parsed.answers.len(), 4200);
    }

    #[test]
    /// RFC 8906 requires a NOERROR answer that does not carry the bit.
    fn reserved_header_z_bit_is_ignored_not_rejected() {
        let mut query = Message::query(
            0x1234,
            Name::from_str("example.com").unwrap(),
            RecordType::A,
        );
        query.header.recursion_desired = true;
        let mut wire = query.try_encode().expect("Could not build the query");
        let flags = u16::from_be_bytes([wire[2], wire[3]]) | 0x0040;
        wire[2..4].copy_from_slice(&flags.to_be_bytes());

        let parsed = Message::parse(&wire).expect("Dropped a query with the Z bit set");
        assert!(parsed.question.is_some());
        assert!(parsed.header.recursion_desired);

        let again = parsed.try_encode().expect("Could not rebuild");
        assert_eq!(
            u16::from_be_bytes([again[2], again[3]]) & 0x0040,
            0,
            "Echoed reserved bits"
        );
    }

    #[test]
    fn update_accepts_empty_rdata_only_for_rfc2136_classes() {
        let mut update = Message::default();
        update.header.opcode = 5;
        update.question = Some(Question {
            name: Name::from_str("example.com").unwrap(),
            qtype: RecordType::SOA,
            qclass: DnsClass::IN,
        });
        update.answers.push(Record {
            name: Name::from_str("host.example.com").unwrap(),
            rtype: RecordType::A,
            class: DnsClass(255),
            ttl: 0,
            rdata: crate::RData::Unknown(RecordType::A.0, Vec::new()),
        });
        let parsed = Message::parse(&update.try_encode().unwrap())
            .expect("Empty RDATA in an ANY prerequisite");
        assert!(matches!(
            &parsed.answers[0].rdata,
            crate::RData::Unknown(1, bytes) if bytes.is_empty()
        ));

        let accepts = |message: &Message| Message::parse(&message.try_encode().unwrap()).is_ok();
        let mut reply = update.clone();
        reply.header.response = true;
        assert!(!accepts(&reply));

        update.answers[0].class = DnsClass::IN;
        assert!(!accepts(&update));

        let mut change = update.answers.remove(0);
        for (class, deletes) in [(255, true), (254, false)] {
            change.class = DnsClass(class);
            update.authorities = vec![change.clone()];
            assert_eq!(accepts(&update), deletes, "{class}");
        }
    }

    #[test]
    fn extended_rcode_roundtrip() {
        let mut m = Message::query(7, Name::from_str("cookie.test").unwrap(), RecordType::A);
        m.header.response = true;
        m.header.rcode = ResponseCode::BadCookie.0;
        m.edns = Some(Edns::default());
        let wire = m.try_encode().unwrap();
        let mut parsed = Message::parse(&wire).unwrap();
        assert_eq!(parsed.header.rcode, ResponseCode::BadCookie.0);
        parsed.header.rcode = 0;
        let again = Message::parse(&parsed.try_encode().unwrap()).unwrap();
        assert_eq!(again.header.rcode, 0, "the OPT kept an old rcode");
    }

    #[test]
    fn a_reply_without_an_opt_gets_one_only_for_an_rcode_that_needs_it() {
        let reply = |rcode: u16| {
            let mut message = Message::query(7, Name::from_str("x.test").unwrap(), RecordType::A);
            message.header.response = true;
            message.header.rcode = rcode;
            message
        };
        for (rcode, opt) in [(0x0f, false), (0x10, true), (0x0fff, true)] {
            let sent = Message::parse(&reply(rcode).try_encode().unwrap()).unwrap();
            assert_eq!((sent.header.rcode, sent.edns.is_some()), (rcode, opt));
        }
        let mut writer = Writer::new();
        let wide = reply(ResponseCode::BadCookie.0);
        wide.try_encode_without_opt_into(&mut writer).unwrap();
        assert_eq!(
            writer.buf,
            reply(wide.header.rcode & 0xf).try_encode().unwrap()
        );
    }

    #[test]
    fn more_entries_than_a_count_holds_are_refused() {
        let mut message = Message::default();
        let smallest = Record::new(Name::root(), 0, crate::RData::Unknown(65_280, Vec::new()));
        message.authorities = vec![smallest; usize::from(u16::MAX) + 1];
        let error = message.try_encode().unwrap_err().to_string();
        assert!(
            error.contains("More than 65,535 DNS authority records"),
            "{error}"
        );
    }

    #[test]
    fn rejects_multiple_or_malformed_opt() {
        let mut multiple = vec![0u8; 12];
        multiple[10..12].copy_from_slice(&2u16.to_be_bytes());
        for _ in 0..2 {
            multiple.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        assert!(Message::parse(&multiple).is_err());

        let mut malformed = vec![0u8; 12];
        malformed[10..12].copy_from_slice(&1u16.to_be_bytes());
        malformed.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 5, 0, 1, 0, 5, 1]);
        assert!(Message::parse(&malformed).is_err());
    }

    #[test]
    fn strict_encoder_rejects_an_rcode_of_more_than_twelve_bits() {
        let mut invalid = Message::query(0x1234, Name::root(), RecordType::A);
        invalid.header.rcode = 0x1000;
        assert!(invalid.try_encode().is_err());
    }

    #[test]
    fn direct_encoder_matches_wire_and_reuses_writer_capacity() {
        let message = Message::query(
            0x5151,
            Name::from_str("direct.example").unwrap(),
            RecordType::A,
        );
        let expected = message.try_encode().unwrap();
        let mut writer = Writer::new();
        writer.buf.reserve(512);

        message.try_encode_into(&mut writer).unwrap();
        assert_eq!(writer.buf, expected);
        let allocation = writer.buf.as_ptr();

        writer.clear();
        message.try_encode_into(&mut writer).unwrap();
        assert_eq!(writer.buf.as_ptr(), allocation);
        assert!(message.try_encode_into(&mut writer).is_err());
    }

    #[test]
    fn an_answer_for_others_leaves_its_opt_out() {
        let mut message = Message::query(9, Name::from_str("a.example").unwrap(), RecordType::A);
        message.edns = Some(Edns::default());
        message.header.rcode = ResponseCode::BadCookie.0;
        let mut writer = Writer::new();
        message.try_encode_without_opt_into(&mut writer).unwrap();
        message.edns = None;
        message.header.rcode &= 0xf;
        assert_eq!(writer.buf, message.try_encode().unwrap());
    }

    #[test]
    fn bounded_writer_stops_before_allocating_an_oversized_wire() {
        let mut message = Message::query(
            0x5252,
            Name::from_str("bounded.example").unwrap(),
            RecordType::A,
        );
        message.header.response = true;
        for octet in 0..=255 {
            message.answers.push(Record::new(
                Name::from_str(&format!("owner-{octet}.bounded.example")).unwrap(),
                60,
                crate::RData::Unknown(16, vec![octet; 128]),
            ));
        }

        let mut writer = Writer::with_limit(512);
        assert!(message.try_encode_into(&mut writer).is_err());
        assert!(writer.buf.len() <= 512);
        assert!(
            writer.buf.capacity() < 4096,
            "Remaining RRsets were not fully expanded"
        );
    }

    #[test]
    fn parser_rejects_trailing_bytes() {
        let mut wire = Message::query(1, Name::from_str("x.test").unwrap(), RecordType::A)
            .try_encode()
            .unwrap();
        wire.push(0);
        assert!(Message::parse(&wire).is_err());
    }

    #[test]
    fn parser_enforces_the_dns_wire_size_limit_before_decoding() {
        let wire = vec![0u8; crate::wire::MAX_DNS_WIRE_LEN + 1];
        let error = Message::parse(&wire).unwrap_err();
        assert!(error.to_string().contains("65,535"), "{error}");
    }

    #[test]
    fn a_response_holds_max_response_records_of_the_smallest_kind_and_no_more() {
        let response = |records: usize| {
            let mut message = Message::query(1, Name::root(), RecordType::NS);
            message.header.response = true;
            let smallest = Record::new(Name::root(), 0, crate::RData::Unknown(65_280, Vec::new()));
            message.answers = vec![smallest; records];
            message.try_encode()
        };
        let full = response(MAX_RESPONSE_RECORDS).unwrap();
        assert!(full.len() + MIN_RECORD_LEN > MAX_DNS_WIRE_LEN);
        assert!(response(MAX_RESPONSE_RECORDS + 1).is_err());
    }

    #[test]
    fn strict_encoder_rejects_out_of_range_opcode() {
        let mut message = Message::default();
        message.header.opcode = 15;
        let sent = Message::parse(&message.try_encode().unwrap()).unwrap();
        assert_eq!(sent.header.opcode, 15);
        message.header.opcode = 16;
        assert!(message.try_encode().is_err());
    }

    #[test]
    fn strict_encoder_rejects_record_type_and_rdata_mismatch() {
        let mismatched = Record {
            name: Name::root(),
            rtype: RecordType::A,
            class: DnsClass::IN,
            ttl: 0,
            rdata: crate::RData::Unknown(RecordType::TXT.0, vec![0]),
        };
        for section in [Section::Answer, Section::Authority, Section::Additional] {
            let message = holding(section, mismatched.clone());
            assert!(message.try_encode().is_err());
        }
    }
}
