use super::*;
use std::time::{Duration, Instant};

use onetdns_proto::Message;

use crate::parse::parse_zone;
use crate::testing::{n, zone};

#[test]
/// Reserving the header at once must keep the bytes and limit failures exact.
fn question_prologue_is_byte_exact_and_fails_atomically() {
    let qname = [
        3, b'W', b'W', b'W', 4, b'f', b'a', b's', b't', 4, b't', b'e', b's', b't', 0,
    ];
    let request = SimpleRequest {
        original_qname: &qname,
        qtype: RecordType::AAAA,
        id: 0x1234,
        request_flags: 0,
        edns: Some(1232),
    };
    let flags = 0x8590;
    let total = 12 + qname.len() + 4;
    let mut writer = Writer::with_limit(total);
    ZoneStore::write_question_prologue(&mut writer, &request, flags, 2, 3);

    let mut expected = vec![0x12, 0x34, 0x85, 0x90, 0, 1, 0, 2, 0, 3, 0, 1];
    expected.extend_from_slice(&qname);
    expected.extend_from_slice(&RecordType::AAAA.0.to_be_bytes());
    expected.extend_from_slice(&DnsClass::IN.0.to_be_bytes());
    assert_eq!(writer.buf, expected);
    assert!(!writer.is_failed());

    let mut too_small = Writer::with_limit(total - 1);
    ZoneStore::write_question_prologue(&mut too_small, &request, flags, 2, 3);
    assert!(too_small.is_failed());
    assert!(too_small.buf.is_empty(), "부분 질문 헤더가 남으면 안 된다");
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-authority --release bench_question_prologue_single_reserve -- --ignored --nocapture"]
/// Measures three appends against one reserve for the question header.
fn bench_question_prologue_single_reserve() {
    use std::hint::black_box;

    fn old_prologue(
        out: &mut Writer,
        request: &SimpleRequest<'_>,
        flags: u16,
        answer_count: u16,
        authority_count: u16,
    ) {
        let mut header = [0u8; 12];
        header[0..2].copy_from_slice(&request.id.to_be_bytes());
        header[2..4].copy_from_slice(&flags.to_be_bytes());
        header[4..6].copy_from_slice(&1u16.to_be_bytes());
        header[6..8].copy_from_slice(&answer_count.to_be_bytes());
        header[8..10].copy_from_slice(&authority_count.to_be_bytes());
        header[10..12].copy_from_slice(&u16::from(request.edns.is_some()).to_be_bytes());
        out.push_bytes(&header);
        out.push_bytes(request.original_qname);
        let mut tail = [0u8; 4];
        tail[0..2].copy_from_slice(&request.qtype.0.to_be_bytes());
        tail[2..4].copy_from_slice(&DnsClass::IN.0.to_be_bytes());
        out.push_bytes(&tail);
    }

    fn run(request: &SimpleRequest<'_>, iterations: usize, candidate: bool) -> Duration {
        let mut out = Writer::with_limit(1232);
        out.buf.reserve(64);
        let started = Instant::now();
        for _ in 0..iterations {
            out.buf.clear();
            if candidate {
                ZoneStore::write_question_prologue(&mut out, request, 0x8500, 16, 0);
            } else {
                old_prologue(&mut out, request, 0x8500, 16, 0);
            }
            black_box(out.buf.as_slice());
        }
        started.elapsed()
    }

    let qname = [
        3, b'w', b'w', b'w', 4, b'f', b'a', b's', b't', 4, b't', b'e', b's', b't', 0,
    ];
    let request = SimpleRequest {
        original_qname: &qname,
        qtype: RecordType::A,
        id: 0x1234,
        request_flags: 0,
        edns: None,
    };
    const ITERATIONS: usize = 4_000_000;
    black_box(run(&request, 100_000, false));
    black_box(run(&request, 100_000, true));
    for round in 0..6 {
        let (old, new) = if round % 2 == 0 {
            (
                run(&request, ITERATIONS, false),
                run(&request, ITERATIONS, true),
            )
        } else {
            let new = run(&request, ITERATIONS, true);
            (run(&request, ITERATIONS, false), new)
        };
        println!(
            "question-prologue round={} old={:.2} ns/query new={:.2} ns/query ratio={:.2}x",
            round + 1,
            old.as_nanos() as f64 / ITERATIONS as f64,
            new.as_nanos() as f64 / ITERATIONS as f64,
            old.as_nanos() as f64 / new.as_nanos() as f64,
        );
    }
}

/// A mismatch would make the answer depend on which path a query took.
#[test]
fn simple_wire_matches_structured_answers_and_shaped_responses() {
    let zone_text = "$ORIGIN fast.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nwww IN A 192.0.2.1\nwww IN A 192.0.2.2\nwww IN AAAA 2001:db8::1\n";
    let mut store = ZoneStore::new();
    store.add(parse_zone(zone_text, "fast.test").unwrap());
    let qname = n("www.fast.test");
    let canonical = qname.canonical_key();
    let original = [
        3, b'W', b'W', b'W', 4, b'f', b'a', b's', b't', 4, b't', b'e', b's', b't', 0,
    ];
    let mut writer = Writer::with_limit(1232);
    assert!(store.write_simple_response(
        &canonical,
        &SimpleRequest {
            original_qname: &original,
            qtype: RecordType::A,
            id: 0x1234,
            request_flags: 0x0100,
            edns: None,
        },
        &mut writer,
    ));
    let direct = onetdns_proto::Message::parse(&writer.buf).unwrap();
    let structured = store.query(&qname, RecordType::A).unwrap();
    assert_eq!(direct.header.id, 0x1234);
    assert!(direct.header.authoritative);
    assert!(direct.header.recursion_desired);
    assert!(!direct.header.recursion_available);
    assert_eq!(direct.answers.len(), structured.answers.len());
    for (direct, structured) in direct.answers.iter().zip(&structured.answers) {
        assert_eq!(direct.rtype, structured.rtype);
        assert_eq!(direct.class, structured.class);
        assert_eq!(direct.ttl, structured.ttl);
        assert_eq!(direct.rdata, structured.rdata);
    }
    assert_eq!(direct.questions[0].name.to_ascii_lower(), "www.fast.test");

    let missing = n("Missing.fast.test");
    writer.clear();
    assert!(store.write_simple_response(
        &missing.canonical_key(),
        &SimpleRequest {
            original_qname: missing.as_uncompressed_wire(),
            qtype: RecordType::A,
            id: 0x2345,
            request_flags: 0x0190,
            edns: None,
        },
        &mut writer,
    ));
    let direct = onetdns_proto::Message::parse(&writer.buf).unwrap();
    let structured = store.query(&missing, RecordType::A).unwrap();
    assert_eq!(direct.header.rcode, 3);
    assert!(direct.header.authoritative);
    assert!(direct.header.recursion_desired);
    assert!(direct.header.recursion_available);
    assert!(direct.header.checking_disabled);
    assert!(direct.answers.is_empty());
    assert_eq!(direct.authorities.len(), 1);
    assert!(direct.authorities[0]
        .name
        .eq_ignore_case(&structured.authority[0].name));
    assert_eq!(direct.authorities[0].rtype, RecordType::SOA);
    assert_eq!(direct.authorities[0].ttl, structured.authority[0].ttl);
    assert_eq!(direct.authorities[0].rdata, structured.authority[0].rdata);

    let mut too_small = Writer::with_limit(40);
    assert!(!store.write_simple_response(
        &missing.canonical_key(),
        &SimpleRequest {
            original_qname: missing.as_uncompressed_wire(),
            qtype: RecordType::A,
            id: 1,
            request_flags: 0,
            edns: None,
        },
        &mut too_small,
    ));
    assert!(too_small.buf.is_empty());

    writer.clear();
    assert!(!store.write_simple_response(
        &canonical,
        &SimpleRequest {
            original_qname: &original,
            qtype: RecordType::MX,
            id: 1,
            request_flags: 0x0080,
            edns: None,
        },
        &mut writer,
    ));
    assert!(writer.buf.is_empty());

    // A large RRset over the limit must roll back fully instead of leaving a half-written
    // answer. The answer block reserves its space at once, so this is decided before the first
    // record is written.
    let mut wide = ZoneStore::new();
    let mut wide_text =
        String::from("$ORIGIN wide.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n");
    for index in 0..64 {
        use std::fmt::Write as _;
        writeln!(wide_text, "many IN A 192.0.2.{}", index + 1).unwrap();
    }
    wide.add(parse_zone(&wide_text, "wide.test").unwrap());
    let wide_name = n("many.wide.test");
    let mut roomy = Writer::with_limit(1232);
    assert!(wide.write_simple_response(
        &wide_name.canonical_key(),
        &SimpleRequest {
            original_qname: wide_name.as_uncompressed_wire(),
            qtype: RecordType::A,
            id: 7,
            request_flags: 0,
            edns: None,
        },
        &mut roomy,
    ));
    let parsed = onetdns_proto::Message::parse(&roomy.buf).unwrap();
    assert_eq!(parsed.answers.len(), 64);
    let structured = wide.query(&wide_name, RecordType::A).unwrap();
    for (direct, structured) in parsed.answers.iter().zip(&structured.answers) {
        assert_eq!(direct.ttl, structured.ttl);
        assert_eq!(direct.rdata, structured.rdata);
    }

    let mut cramped = Writer::with_limit(512);
    assert!(!wide.write_simple_response(
        &wide_name.canonical_key(),
        &SimpleRequest {
            original_qname: wide_name.as_uncompressed_wire(),
            qtype: RecordType::A,
            id: 8,
            request_flags: 0,
            edns: None,
        },
        &mut cramped,
    ));
    assert!(cramped.buf.is_empty());

    let mut delegated = ZoneStore::new();
    delegated.add(zone());
    let delegated_name = n("www.example.com");
    assert!(!delegated.write_simple_response(
        &delegated_name.canonical_key(),
        &SimpleRequest {
            original_qname: &delegated_name.canonical_key(),
            qtype: RecordType::A,
            id: 1,
            request_flags: 0x0080,
            edns: None,
        },
        &mut writer,
    ));
    assert!(writer.buf.is_empty());

    let shaped_zones = [
        (
            "$ORIGIN wild.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n*.branch IN A 192.0.2.1\n",
            "wild.test",
            "missing.branch.wild.test",
        ),
        (
            "$ORIGIN dname.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nold IN DNAME target.example.\n",
            "dname.test",
            "missing.old.dname.test",
        ),
        (
            "$ORIGIN ent.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nleaf.branch IN A 192.0.2.1\n",
            "ent.test",
            "branch.ent.test",
        ),
    ];
    for (zone_text, origin, query) in shaped_zones {
        let mut shaped = ZoneStore::new();
        shaped.add(parse_zone(zone_text, origin).unwrap());
        let query = n(query);
        writer.clear();
        assert!(shaped.write_simple_response(
            &query.canonical_key(),
            &SimpleRequest {
                original_qname: query.as_uncompressed_wire(),
                qtype: RecordType::A,
                id: 1,
                request_flags: 0,
                edns: None,
            },
            &mut writer,
        ));
        let direct = Message::parse(&writer.buf).unwrap();
        let structured = shaped.query(&query, RecordType::A).unwrap();
        assert_eq!(direct.header.rcode, u16::from(structured.rcode));
        assert_eq!(direct.answers, structured.answers);
        assert_eq!(direct.authorities, structured.authority);
    }
}

/// The fast path must not change zone state; queries must not affect each other.
#[test]
fn shaped_zone_direct_wire_is_query_local() {
    let zone_text = "$ORIGIN mixed.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n*.wild IN A 192.0.2.1\nleaf.empty IN A 192.0.2.2\nold IN DNAME target.example.\n";
    let mut store = ZoneStore::new();
    store.add(parse_zone(zone_text, "mixed.test").unwrap());

    for query in ["OuTsIdE.mixed.test", "missing.empty.mixed.test"] {
        let qname = n(query);
        let mut writer = Writer::with_limit(1232);
        assert!(store.write_simple_response(
            &qname.canonical_key(),
            &SimpleRequest {
                original_qname: qname.as_uncompressed_wire(),
                qtype: RecordType::A,
                id: 0x3456,
                request_flags: 0x0190,
                edns: None,
            },
            &mut writer,
        ));
        let direct = Message::parse(&writer.buf).unwrap();
        let structured = store.query(&qname, RecordType::A).unwrap();
        assert_eq!(direct.header.rcode, 3, "{query}");
        assert_eq!(direct.header.rcode, u16::from(structured.rcode), "{query}");
        assert_eq!(direct.answers, structured.answers, "{query}");
        assert_eq!(direct.authorities.len(), 1, "{query}");
        assert_eq!(direct.authorities[0], structured.authority[0], "{query}");
        assert_eq!(direct.authorities[0].ttl, 60, "{query}");
    }

    for query in [
        "hit.wild.mixed.test",
        "empty.mixed.test",
        "BeLoW.old.mixed.test",
    ] {
        let qname = n(query);
        let mut writer = Writer::with_limit(1232);
        assert!(store.write_simple_response(
            &qname.canonical_key(),
            &SimpleRequest {
                original_qname: qname.as_uncompressed_wire(),
                qtype: RecordType::A,
                id: 1,
                request_flags: 0,
                edns: None,
            },
            &mut writer,
        ));
        let direct = Message::parse(&writer.buf).unwrap();
        let structured = store.query(&qname, RecordType::A).unwrap();
        assert_eq!(direct.header.rcode, u16::from(structured.rcode), "{query}");
        assert_eq!(direct.answers, structured.answers, "{query}");
        assert_eq!(direct.authorities, structured.authority, "{query}");
        if direct.answers.is_empty() {
            assert_eq!(direct.authorities[0].ttl, 60, "{query}");
        } else {
            assert!(direct.answers.iter().all(|record| record.ttl == 300));
        }
    }

    for (zone_text, query) in [
        (
            "$ORIGIN mixed.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n*.alias IN CNAME outside.example.\n",
            "hit.alias.mixed.test",
        ),
        (
            "$ORIGIN mixed.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nold IN DNAME target.mixed.test.\nhost.target IN A 192.0.2.9\n",
            "host.old.mixed.test",
        ),
    ] {
        let mut store = ZoneStore::new();
        store.add(parse_zone(zone_text, "mixed.test").unwrap());
        let qname = n(query);
        let mut writer = Writer::with_limit(1232);
        assert!(!store.write_simple_response(
        &qname.canonical_key(),
        &SimpleRequest {
            original_qname: qname.as_uncompressed_wire(),
            qtype: RecordType::A,
            id: 1,
            request_flags: 0,
            edns: None,
        },
        &mut writer,
    ));
        assert!(writer.buf.is_empty(), "{query}");
    }
}
