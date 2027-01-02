use super::*;
use crate::{Message, Name, Record, ResponseCode};

const MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f];

fn query() -> Message {
    Message::query(1, Name::from_str("x.test").unwrap(), RecordType::A)
}

fn sent(message: &Message) -> Message {
    Message::parse(&message.try_encode().unwrap()).unwrap()
}

fn sent_options(query: &[u8]) -> Vec<(u16, &[u8])> {
    let (opt, end) = record_at(query, skip_questions(query).unwrap()).unwrap();
    assert_eq!((opt.rtype, end), (RecordType::OPT, query.len()));
    OptionReader::new(opt.rdata).collect()
}

#[test]
fn an_opt_record_reads_back_as_it_was_written() {
    let mut edns = Edns {
        udp_payload: 4096,
        version: 1,
        dnssec_ok: true,
        pad_to: 1,
        ..Edns::default()
    };
    assert!(edns.options.push(EDNS_NSID, &[0; 3]));
    assert!(edns.options.push(EDNS_CLIENT_MAC, &MAC));
    let mut message = query();
    message.header.rcode = 0x0abc;
    message.edns = Some(edns);
    let read = sent(&message);
    assert_eq!(read.edns, message.edns);
    assert_eq!(read.header.rcode, 0x0abc);
    assert!(read.additionals.is_empty());

    message.edns.as_mut().unwrap().dnssec_ok = false;
    assert_eq!(sent(&message).edns, message.edns);
    message.edns.as_mut().unwrap().pad_to = 0;
    assert_eq!(sent(&message).edns, message.edns);
}

#[test]
fn only_the_dnssec_ok_flag_is_read_and_sent() {
    let mut message = query();
    message.edns = Some(Edns::default());
    let mut wire = message.try_encode().unwrap();
    let flags = wire.len() - 4;
    wire[flags..flags + 2].copy_from_slice(&[0x7f, 0xff]);
    let read = Message::parse(&wire).unwrap();
    assert_eq!(read.edns, message.edns);
    assert_eq!(read.try_encode().unwrap(), message.try_encode().unwrap());
}

#[test]
fn an_option_cut_anywhere_refuses_the_message() {
    for code in [EDNS_NSID, EDNS_PADDING] {
        let mut message = query();
        let mut edns = Edns::default();
        edns.options.push(code, &[0; 3]);
        message.edns = Some(edns);
        let whole = message.try_encode().unwrap();
        let options = 4 + 3;
        let length = whole.len() - options - 2;
        for cut in 1..options {
            let mut wire = whole[..whole.len() - cut].to_vec();
            wire[length..length + 2].copy_from_slice(&((options - cut) as u16).to_be_bytes());
            assert!(Message::parse(&wire).is_err(), "{code} {cut}");
        }
        let mut empty = whole[..whole.len() - options].to_vec();
        empty[length..].copy_from_slice(&[0, 0]);
        assert_eq!(Message::parse(&empty).unwrap().edns, Some(Edns::default()));
    }
}

#[test]
fn padding_that_arrives_leaves_a_mark_and_no_bytes() {
    let zeros = [0; 300];
    let (padding, empty) = ((EDNS_PADDING, &zeros[..]), (EDNS_PADDING, &[][..]));
    let subnet = (EDNS_CLIENT_SUBNET, &b"net"[..]);
    let reason = (EDE_OPTION, &b"\x00\x0fwhy"[..]);
    let arrived = |options: &[(u16, &[u8])]| {
        let mut message = query();
        let edns = message.edns.insert(Edns::default());
        for (code, data) in options {
            assert!(edns.options.push(*code, data));
        }
        sent(&message).edns.unwrap()
    };
    let plain = arrived(&[subnet, reason]);
    assert_eq!(plain.pad_to, 0);
    for options in [
        &[padding, subnet, reason][..],
        &[subnet, padding, reason],
        &[subnet, reason, padding],
        &[empty, subnet, padding, padding, reason, empty],
    ] {
        let marked = Edns {
            pad_to: 1,
            ..plain.clone()
        };
        assert_eq!(arrived(options), marked);
    }
    for options in [&[padding][..], &[empty], &[padding, padding]] {
        let marked = Edns {
            pad_to: 1,
            ..Edns::default()
        };
        assert_eq!(arrived(options), marked);
    }
}

#[test]
fn options_are_found_changed_and_dropped_by_code() {
    let mut options = EdnsOptions::default();
    for (code, data) in [(8, &b"net"[..]), (12, b""), (8, b"again"), (15, b"why")] {
        assert!(options.push(code, data));
    }
    let list = |options: &EdnsOptions| {
        let options = options.iter().map(|(code, data)| (code, data.to_vec()));
        options.collect::<Vec<_>>()
    };
    assert_eq!(options.get(8), Some(&b"net"[..]));
    assert_eq!(options.get(12), Some(&b""[..]));
    assert_eq!(options.get(10), None);

    assert!(options.set(8, b"one"));
    let set = [(12, vec![]), (15, b"why".to_vec()), (8, b"one".to_vec())];
    assert_eq!(list(&options), set);
    options.retain(|code| code != 15);
    assert_eq!(list(&options), [set[0].clone(), set[2].clone()]);
    options.retain(|_| false);
    assert!(options.is_empty() && list(&options).is_empty());
}

#[test]
fn an_option_that_does_not_fit_the_record_is_left_out() {
    let mut options = EdnsOptions::default();
    let most = usize::from(u16::MAX) - 4;
    assert!(!options.push(1, &vec![0; most + 1]));
    assert!(options.is_empty());
    assert!(options.push(1, &vec![0; most - 4]));
    let full = options.clone();
    assert!(!options.push(2, &[0]));
    assert_eq!(options, full);
    assert!(options.push(2, &[]));
    assert!(!options.push(3, &[]));
    assert_eq!(options.as_bytes().len(), usize::from(u16::MAX));
}

#[test]
fn a_reason_is_a_code_and_a_text() {
    let mut edns = Edns::default();
    assert_eq!(edns.ede(), None);
    assert!(edns.push_ede(ede_code::BLOCKED, "why"));
    assert_eq!(edns.options.get(EDE_OPTION), Some(&b"\x00\x0fwhy"[..]));
    assert_eq!(edns.ede(), Some((ede_code::BLOCKED, "why".into())));
}

#[test]
fn padding_fills_the_message_up_to_the_block() {
    let mut message = query();
    let mut edns = Edns::default();
    edns.options.push(EDNS_CLIENT_MAC, &MAC);
    message.edns = Some(edns);
    let plain = message.try_encode().unwrap().len();
    let head = 4;
    for block in [
        1,
        2,
        128,
        468,
        (plain + head) as u16,
        (plain + head - 1) as u16,
    ] {
        message.edns.as_mut().unwrap().pad_to = block;
        let wire = message.try_encode().unwrap();
        let block = usize::from(block);
        assert_eq!(wire.len(), (plain + head).next_multiple_of(block));
        let zeros = vec![0; wire.len() - plain - head];
        let options = [(EDNS_CLIENT_MAC, &MAC[..]), (EDNS_PADDING, &zeros[..])];
        assert_eq!(sent_options(&wire), options);
    }
}

#[test]
fn a_query_fills_its_block_with_or_without_an_opt() {
    let mut options = EdnsOptions::default();
    options.push(EDNS_CLIENT_SUBNET, &[0, 1, 24, 0, 192, 0, 2]);
    let held = Edns {
        dnssec_ok: true,
        options,
        ..Edns::default()
    };
    let far = "b".repeat(63);
    for len in 1..=63 {
        let near = "a".repeat(len);
        for (name, edns) in [
            (format!("{near}.test"), None),
            (format!("{near}.test"), Some(Edns::default())),
            (format!("{near}.test"), Some(held.clone())),
            (format!("{near}.{far}.test"), None),
            (format!("{near}.{far}.test"), Some(held.clone())),
        ] {
            let mut query = query();
            query.question.as_mut().unwrap().name = Name::from_str(&name).unwrap();
            query.edns = edns;
            let mut out = Writer::new();
            query.try_encode_into(&mut out).unwrap();
            let opt = usize::from(query.edns.is_none()) * EMPTY_OPT_LEN;
            let least = out.buf.len() + opt + OPTION_HEAD_LEN;

            out.pad_query(1400);

            assert_eq!(out.buf.len(), least.next_multiple_of(128), "{name}");
            let edns = query.edns.take().unwrap_or(Edns {
                udp_payload: 1400,
                ..Edns::default()
            });
            query.edns = Some(Edns { pad_to: 1, ..edns });
            assert_eq!(Message::parse(&out.buf).unwrap(), query, "{name}");
            let zeros = sent_options(&out.buf).pop().unwrap().1;
            assert!(zeros.iter().all(|&byte| byte == 0), "{name}");
        }
    }
}

#[test]
fn only_a_question_with_at_most_its_opt_is_padded() {
    let address = crate::RData::A([192, 0, 2, 1].into());
    let glue = Record::new(Name::from_str("glue.test").unwrap(), 60, address);
    let signature = Record::new(Name::root(), 0, crate::RData::Unknown(250, vec![1]));
    let untouched = |records: &[Record], edns: Option<Edns>, cut: usize| {
        let mut message = query();
        message.additionals = records.to_vec();
        message.edns = edns;
        let mut out = Writer::new();
        message.try_encode_into(&mut out).unwrap();
        out.buf.truncate(out.buf.len() - cut);
        let before = out.buf.clone();
        out.pad_query(1232);
        assert_eq!(out.buf, before, "{records:?} {cut}");
    };
    for records in [
        &[glue.clone()][..],
        &[signature.clone()],
        &[glue, signature],
    ] {
        untouched(records, None, 0);
        untouched(records, Some(Edns::default()), 0);
    }
    for cut in 1..EMPTY_OPT_LEN {
        untouched(&[], Some(Edns::default()), cut);
    }
    let mut empty = Writer::new();
    empty.pad_query(1232);
    assert!(empty.buf.is_empty());
}

#[test]
fn padding_stops_at_the_longest_message_and_never_costs_an_answer() {
    let mut message = query();
    message.edns = Some(Edns {
        pad_to: 468,
        ..Edns::default()
    });
    let plain = {
        let mut bare = message.clone();
        bare.edns.as_mut().unwrap().pad_to = 0;
        bare.try_encode().unwrap().len()
    };
    let length_within = |limit: usize| {
        let mut writer = Writer::with_limit(limit);
        message.try_encode_into(&mut writer).unwrap();
        writer.buf.len()
    };
    assert_eq!(length_within(468), 468);
    assert_eq!(length_within(300), 300);
    assert_eq!(length_within(plain + 4), plain + 4);
    assert_eq!(length_within(plain + 3), plain);
    assert_eq!(length_within(plain), plain);
}

#[test]
fn an_opt_added_to_a_written_message_is_the_one_the_encoder_writes() {
    let subnet = [0, 1, 24, 0, 192, 0, 2];
    let mut encoded_subnet = EdnsOptions::default();
    encoded_subnet.push(EDNS_CLIENT_SUBNET, &subnet);
    let address = crate::RData::A([192, 0, 2, 1].into());
    let glue = Record::new(Name::from_str("glue.test").unwrap(), 60, address);
    for (glues, dnssec_ok, rcode, pad_to) in [
        (0, false, 0, 0),
        (1, true, 0x0abc, 468),
        (255, false, 3, 128),
    ] {
        let mut message = query();
        message.additionals = vec![glue.clone(); glues];
        message.header.rcode = rcode & 0xf;
        let without = || {
            let mut out = Writer::new();
            message.try_encode_into(&mut out).unwrap();
            out
        };
        let (mut added, mut appended) = (without(), without());

        let mut opt = added.append_opt(1232, dnssec_ok);
        opt.set_extended_rcode(rcode);
        opt.push(EDNS_COOKIE, &[&[1; 8], &[2; 16]]);
        opt.push_ede(ede_code::BLOCKED, "why");
        opt.push_encoded(encoded_subnet.as_bytes());
        opt.finish(pad_to);

        let mut edns = Edns {
            dnssec_ok,
            pad_to,
            ..Edns::default()
        };
        let cookie = [[1; 8], [2; 8], [2; 8]].concat();
        edns.options.push(EDNS_COOKIE, &cookie);
        edns.push_ede(ede_code::BLOCKED, "why");
        edns.options.push(EDNS_CLIENT_SUBNET, &subnet);
        edns.append_to(rcode, &mut appended);

        message.header.rcode = rcode;
        message.edns = Some(edns);
        let encoded = message.try_encode().unwrap();
        assert_eq!(added.buf, encoded, "{glues}");
        assert_eq!(appended.buf, encoded, "{glues}");
    }
}

#[test]
fn an_opt_the_message_has_no_room_for_fails_the_writer() {
    let plain = query().try_encode().unwrap().len();
    let option = 4 + 2;
    for room in 0..EMPTY_OPT_LEN + option {
        let mut out = Writer::new();
        query().try_encode_into(&mut out).unwrap();
        out.limit_to(plain + room);
        let mut opt = out.append_opt(1232, true);
        opt.set_extended_rcode(ResponseCode::BadCookie.0);
        opt.push(EDNS_TCP_KEEPALIVE, &[&[0, 1]]);
        opt.finish(128);
        let limit = plain + room;
        assert_eq!(out.error(), Some(&ProtoError::TooLong { limit }));
        assert!(out.buf.len() <= limit, "{room}");
    }
}

#[test]
fn a_signature_stays_behind_the_opt_record() {
    let mut message = query();
    let address = crate::RData::A([192, 0, 2, 1].into());
    let glue = Record::new(Name::from_str("glue.test").unwrap(), 60, address);
    let signature = Record::new(Name::root(), 0, crate::RData::Unknown(250, vec![1]));
    message.additionals = vec![glue, signature.clone()];
    message.edns = Some(Edns::default());
    let wire = message.try_encode().unwrap();
    let mut last = Writer::new();
    signature.encode(&mut last);
    assert!(wire.ends_with(&last.buf));
    let opt = empty_opt(UNFRAGMENTED_UDP_PAYLOAD, false);
    let at = wire.len() - last.buf.len() - opt.len();
    assert_eq!(wire[at..at + opt.len()], opt);
    assert_eq!(sent(&message).additionals.len(), 2);

    let mut behind = wire[..at].to_vec();
    behind.extend_from_slice(&last.buf);
    behind.extend_from_slice(&opt);
    let error = Message::parse(&behind).unwrap_err().to_string();
    assert!(error.contains("must come last"), "{error}");
}

#[test]
fn an_opt_record_has_its_place_and_the_root_for_an_owner() {
    let opt = empty_opt(1232, false);
    let holding = |section: usize, owner: &[u8]| {
        let mut wire = vec![0u8; 12];
        wire[section] = 1;
        wire.extend_from_slice(owner);
        wire.extend_from_slice(&opt[1..]);
        Message::parse(&wire).map(|message| message.edns.is_some())
    };
    assert_eq!(holding(11, &[0]), Ok(true));
    assert!(holding(11, b"\x01x\x00").is_err());
    for section in [7, 9] {
        assert!(holding(section, &[0]).is_err(), "{section}");
    }

    let record = Record {
        name: Name::root(),
        rtype: RecordType::OPT,
        class: crate::DnsClass(1232),
        ttl: 0,
        rdata: crate::RData::Unknown(RecordType::OPT.0, Vec::new()),
    };
    let mut message = query();
    message.additionals = vec![record];
    assert!(message.try_encode().is_err());
}
