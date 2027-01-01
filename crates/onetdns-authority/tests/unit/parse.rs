use super::*;
use std::net::Ipv4Addr;

fn rdata(origin: &str, line: &str) -> Result<RData, String> {
    let (rtype, text) = line.split_once(' ').unwrap();
    let origin = Name::from_str(origin).unwrap();
    parse_rdata_text(RecordType::from_name(rtype).unwrap(), text, &origin)
}

#[test]
fn utf8_bom_prefixed_zone_parses() {
    let body = "$ORIGIN bom.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.2\n";
    let with_bom = format!("\u{feff}{body}");
    let plain = parse_zone(body, "bom.test").unwrap();
    let bommed = parse_zone(&with_bom, "bom.test").unwrap();
    assert_eq!(bommed.soa().serial, plain.soa().serial);
    assert_eq!(
        bommed.axfr_records().len(),
        plain.axfr_records().len(),
        "BOM이 첫 레코드를 삼키면 안 된다"
    );
}

#[test]
fn a_first_record_without_an_owner_belongs_to_the_current_origin() {
    let records = parse_records(
        "$ORIGIN given.test.\n  A 192.0.2.1\nb A 192.0.2.2\n  TXT b\n",
        "file",
    )
    .unwrap();
    let owners: Vec<String> = records.iter().map(|r| r.name.to_string()).collect();
    assert_eq!(owners, ["given.test.", "b.given.test.", "b.given.test."]);
}

#[test]
fn a_new_origin_moves_the_same_name_but_not_an_omitted_one() {
    let text = "www A 192.0.2.1\n$ORIGIN sub.old.test.\n  TXT kept\nwww A 192.0.2.2\n";
    let records = parse_records(text, "old.test").unwrap();
    let owners: Vec<String> = records.iter().map(|r| r.name.to_string()).collect();
    assert_eq!(
        owners,
        ["www.old.test.", "www.old.test.", "www.sub.old.test."]
    );
}

#[test]
fn a_line_that_says_too_much_is_refused() {
    let reads = |line: &str| parse_records(line, "one.test").is_ok();
    for line in ["www 60 IN A 192.0.2.1", "www IN 60 A 192.0.2.1", "$TTL 60"] {
        assert!(reads(line), "{line}");
    }
    for line in [
        "www 60 120 A 192.0.2.1",
        "www 60 IN 120 A 192.0.2.1",
        "www IN IN A 192.0.2.1",
        "www IN 60 IN A 192.0.2.1",
        "$TTL 60 120",
        "$TTL",
        "$ORIGIN a.test. b.test.",
    ] {
        assert!(!reads(line), "{line}");
    }
}

#[test]
fn an_added_record_without_a_ttl_takes_that_of_its_rrset() {
    let zone = parse_zone(
        "@ 60 IN SOA ns admin 1 300 60 86400 60\n@ 60 IN NS ns\nWWW 7200 IN A 192.0.2.1\n",
        "ttl.test",
    )
    .unwrap();
    let text = "www IN A 192.0.2.2\nwww IN AAAA 2001:db8::2\nwww 30 IN A 192.0.2.3\n\
                $TTL 300\nwww IN A 192.0.2.4\n@ IN NS ns2\nnew IN A 192.0.2.5\n";
    let ttls: Vec<u32> = parse_added_records(text, &zone)
        .unwrap()
        .iter()
        .map(|record| record.ttl)
        .collect();
    assert_eq!(ttls, [7200, 3600, 30, 7200, 60, 300]);
}

#[test]
fn a_name_without_a_final_dot_is_under_the_origin() {
    for (name, origin, expected) in [
        ("www", "example.com", "www.example.com"),
        ("ns.other.net.", "example.com", "ns.other.net"),
        ("@", "example.com", "example.com"),
        ("a", "example.com.", "a.example.com"),
        ("a\\.", "example.com", "a\\..example.com"),
        ("com", ".", "com"),
    ] {
        let origin = Name::from_str(origin).unwrap();
        let read = parse_name(name, &origin).unwrap();
        assert_eq!(read.to_ascii_lower(), expected);
    }
}

#[test]
fn a_name_ending_in_a_backslash_is_absolute() {
    for (text, absolute) in [
        (r"a\\.", true),
        (r"a\\\\.", true),
        (r"a\.", false),
        (r"a\\\.", false),
        (r"a\\", false),
    ] {
        let name = parse_name(text, &Name::from_str("zone.test").unwrap()).unwrap();
        assert_eq!(name.num_labels() == 1, absolute, "{text} -> {name}");
        let written = name.to_string();
        assert_eq!(
            parse_name(&written, &Name::from_str("other.test").unwrap()).unwrap(),
            name,
            "{written}"
        );
    }
}

#[test]
fn an_escaped_space_at_the_end_of_a_record_stays() {
    let records = parse_records("a TXT x\\ \nb TXT y\\  ; note\n", "zone.test").unwrap();
    let texts: Vec<&RData> = records.iter().map(|record| &record.rdata).collect();
    assert_eq!(
        texts,
        [
            &RData::Txt(vec![b"x ".to_vec()]),
            &RData::Txt(vec![b"y ".to_vec()])
        ]
    );
}

#[test]
fn quoted_txt_strings_keep_their_spaces() {
    let records = parse_records(r#"@ IN TXT "hello world" "more""#, "zone.test").unwrap();
    assert_eq!(
        records[0].rdata,
        RData::Txt(vec![b"hello world".to_vec(), b"more".to_vec()])
    );
}

#[test]
fn txt_keeps_quoted_and_escaped_parentheses() {
    let records = parse_records("note TXT ( \"a (b)\" c\\(d )\n", "example.test.").unwrap();
    assert_eq!(
        records[0].rdata,
        RData::Txt(vec![b"a (b)".to_vec(), b"c(d".to_vec()])
    );
}

#[test]
fn zonemd_presentation_parses_to_wire() {
    let digest = "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c";
    let line = format!("ZONEMD 2018031900 1 1 {} {}", &digest[..48], &digest[48..]);
    let RData::Unknown(63, wire) = rdata("example", &line).unwrap() else {
        panic!("ZONEMD는 타입 번호와 원래 바이트로 담긴다");
    };
    assert_eq!(&wire[..4], &2018031900u32.to_be_bytes());
    assert_eq!(&wire[4..6], &[1, 1]);
    assert_eq!(wire.len(), 6 + 48);
    assert!(rdata("example", "ZONEMD 1 1 1 00ff").is_err());

    let text = format!(
        "$ORIGIN example.\n@ 86400 IN SOA ns1 admin 2018031900 1800 900 604800 86400\n@ 86400 IN NS ns1\nns1 3600 IN A 203.0.113.63\n@ 86400 IN ZONEMD 2018031900 1 1 (\n {}\n {} )\n",
        &digest[..48],
        &digest[48..]
    );
    parse_zone(&text, "example").expect("괄호로 나눈 ZONEMD가 든 영역");
}

#[test]
fn presigned_zone_with_an_empty_non_terminal_loads() {
    let text = "$ORIGIN example.\n\
        @ 3600 IN SOA ns admin 1 3600 600 86400 300\n\
        @ 3600 IN NS ns\n\
        ns 3600 IN A 192.0.2.1\n\
        @ 3600 IN NSEC3PARAM 1 0 0 -\n\
        CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T 300 IN NSEC3 1 0 0 - CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5U\n";
    let zone = parse_zone(text, "example").expect("타입 없는 NSEC3가 든 영역을 읽어야 합니다");
    let nsec3 = zone
        .axfr_records()
        .into_iter()
        .find(|record| record.rtype == RecordType::NSEC3)
        .expect("NSEC3가 남아야 합니다");
    let RData::Unknown(50, wire) = &nsec3.rdata else {
        panic!("NSEC3는 타입 번호와 원래 바이트로 담긴다");
    };
    assert_eq!(
        wire.len(),
        5 + 1 + 20,
        "비트맵 없이 다음 해시에서 끝나야 합니다"
    );
}

#[test]
fn signatures_and_bitmaps_read_every_registered_type() {
    let pr = |line: &str| rdata("example", line);
    for covered in ["NSEC3PARAM", "TLSA", "SSHFP", "URI", "ZONEMD", "HINFO"] {
        let line = format!(
            "RRSIG {covered} 13 1 3600 20260901000000 20260801000000 12345 example. AQIDBA=="
        );
        pr(&line).unwrap_or_else(|error| panic!("{covered}: {error}"));
    }
    let apex = pr("NSEC3 1 0 0 - CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T NS SOA RRSIG DNSKEY NSEC3PARAM");
    let Ok(RData::Unknown(50, wire)) = apex else {
        panic!("NSEC3 기대: {apex:?}");
    };
    // Window 0, seven bytes: NS(2) SOA(6) RRSIG(46) DNSKEY(48) NSEC3PARAM(51).
    assert_eq!(wire[wire.len() - 9..], [0, 7, 0x22, 0, 0, 0, 0, 0x02, 0x90]);
}

#[test]
fn hex_rdata_multibyte_token_does_not_panic() {
    for line in ["TLSA 3 1 1 €a", "SSHFP 4 2 €a", "TYPE99 \\# 2 €a"] {
        assert!(rdata("example.com", line).is_err(), "{line}");
    }
}

#[test]
fn known_types_in_the_generic_form_read_as_their_type() {
    let records = parse_records(
        concat!(
            "a A \\# 4 C0000201\n",
            "b TYPE1 \\# 4 C0000201\n",
            "c MX \\# 5 000A 016D00\n",
            "d TXT \\# 4 03616263\n",
            "e TYPE17 \\# 4 016D0000\n",
        ),
        "example.test.",
    )
    .unwrap();
    let rdata: Vec<_> = records.iter().map(|record| record.rdata.clone()).collect();
    assert_eq!(
        rdata,
        [
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            RData::Mx {
                preference: 10,
                exchange: Name::from_str("m.").unwrap(),
            },
            RData::Txt(vec![b"abc".to_vec()]),
            RData::Unknown(17, vec![1, b'm', 0, 0]),
        ],
        "RP 같은 옛 타입만 바이트로 남고, 나머지는 자기 타입으로 읽혀야 합니다"
    );
}

#[test]
fn the_generic_form_refuses_what_its_type_cannot_hold() {
    for line in [
        "A \\# 3 C00002",
        "A \\# 5 C000020100",
        "CNAME \\# 2 C000",
        "MX \\# 4 000A C000",
        "TYPE17 \\# 3 C00000",
    ] {
        let parsed = rdata("example.test", line);
        assert!(parsed.is_err(), "{line} 을 거절해야 합니다: {parsed:?}");
    }
}

#[test]
fn fixed_fields_take_nothing_after_them() {
    for line in [
        "x A 192.0.2.1 192.0.2.2",
        "x AAAA 2001:db8::1 2001:db8::2",
        "x NS a.example. b.example.",
        "x CNAME a.example. b",
        "x DNAME a.example. b",
        "x PTR a.example. b",
        "x MX 10 m.example. 20",
        "x SRV 1 2 3 t.example. 4",
        "@ SOA ns hostmaster 1 2 3 4 5 6",
        "x NAPTR 1 2 \"u\" \"E2U+sip\" \"\" t.example. x",
        "x NSEC3PARAM 1 0 0 - 1",
    ] {
        let parsed = parse_records(line, "example.test.");
        assert!(
            parsed
                .as_ref()
                .is_err_and(|error| error.contains("extra text")),
            "{line} 의 남는 토큰을 거절해야 합니다: {parsed:?}"
        );
        let (fixed, _) = line.rsplit_once(' ').unwrap();
        assert!(
            parse_records(fixed, "example.test.").is_ok(),
            "{fixed} 는 읽혀야 합니다"
        );
    }
}

#[test]
fn a_quoted_generic_token_is_text() {
    let records = parse_records("note TXT \"\\#\" 4\n", "example.test.").unwrap();
    assert_eq!(
        records[0].rdata,
        RData::Txt(vec![b"#".to_vec(), b"4".to_vec()])
    );
}

#[test]
fn record_data_reads_as_its_fields() {
    let target = || Name::from_str("svc.example.net").unwrap();
    let naptr = onetdns_proto::rdata::Naptr {
        order: 100,
        preference: 10,
        flags: b"U".to_vec(),
        services: b"E2U+sip".to_vec(),
        regexp: b"!regexp!".to_vec(),
        replacement: Name::from_str("_sip.example.com").unwrap(),
    };
    for (line, expected) in [
        (
            "TLSA 3 1 1 abcdef",
            RData::Tlsa {
                usage: 3,
                selector: 1,
                matching: 1,
                data: vec![0xab, 0xcd, 0xef],
            },
        ),
        (
            "SSHFP 4 2 001122",
            RData::Sshfp {
                algorithm: 4,
                fp_type: 2,
                fingerprint: vec![0x00, 0x11, 0x22],
            },
        ),
        (
            r#"NAPTR 100 10 "U" "E2U+sip" "!regexp!" _sip.example.com."#,
            RData::Naptr(Box::new(naptr)),
        ),
        (
            r#"URI 10 1 "https://ex.com/""#,
            RData::Uri {
                priority: 10,
                weight: 1,
                target: b"https://ex.com/".to_vec(),
            },
        ),
        (
            "HTTPS 0 svc.example.net.",
            RData::Https {
                priority: 0,
                target: target(),
                params: Box::default(),
            },
        ),
        (
            "SVCB 1 svc.example.net. port=443",
            RData::Svcb {
                priority: 1,
                target: target(),
                params: Box::new([(3, Box::new([0x01, 0xbb]))]),
            },
        ),
    ] {
        assert_eq!(rdata("example.com", line).unwrap(), expected, "{line}");
    }
}

#[test]
fn service_parameters_are_sorted_and_encoded() {
    for (text, expected) in [
        (
            "port=443 alpn=h2",
            vec![(1, b"\x02h2".to_vec()), (3, vec![0x01, 0xbb])],
        ),
        ("alpn=h2,h3", vec![(1, b"\x02h2\x02h3".to_vec())]),
        (r"alpn=one\\,two", vec![(1, b"\x07one,two".to_vec())]),
        (
            "ipv4hint=192.0.2.1,192.0.2.2",
            vec![(4, vec![192, 0, 2, 1, 192, 0, 2, 2])],
        ),
        ("key65000=hello", vec![(65000, b"hello".to_vec())]),
    ] {
        let RData::Svcb { params, .. } = rdata("example.com", &format!("SVCB 1 . {text}")).unwrap()
        else {
            panic!("{text}");
        };
        let params: Vec<_> = params
            .iter()
            .map(|(key, value)| (*key, value.to_vec()))
            .collect();
        assert_eq!(params, expected, "{text}");
    }
}

/// The wire is what BIND gives for the same text.
#[test]
fn a_dnssec_record_reads_as_its_wire() {
    for (line, rtype, wire) in [
        (
            "DS 3643 13 2 20e3e957e3b70393",
            43,
            "0e3b0d0220e3e957e3b70393",
        ),
        ("CDS 12345 13 2 0123", 59, "30390d020123"),
        ("DNSKEY 256 3 13 AQIDBA==", 48, "0100030d01020304"),
        ("CDNSKEY 257 3 13 AQIDBA==", 60, "0101030d01020304"),
        (
            "RRSIG A 13 3 3600 20260901000000 20260801000000 12345 sec.test. AQIDBA==",
            46,
            "00010d0300000e106a9615806a6d370030390373656304746573740001020304",
        ),
        (
            "NSEC next.sec.test. A AAAA RRSIG NSEC",
            47,
            "046e657874037365630474657374000006400000080003",
        ),
        (
            "NSEC next.sec.test. A TYPE300",
            47,
            "046e657874037365630474657374000001400106000000000008",
        ),
        (
            "NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T A RRSIG",
            50,
            "0101000003aabbcc14666f6f016e2391836669dc19cbcc8e99946554bd0006400000000002",
        ),
        ("NSEC3PARAM 1 0 0 aabbcc", 51, "0100000003aabbcc"),
        ("NSEC3PARAM 1 0 0 -", 51, "0100000000"),
    ] {
        let wire = onetdns_core::from_hex(wire).unwrap();
        assert_eq!(
            rdata("example.com", line),
            Ok(RData::Unknown(rtype, wire)),
            "{line}"
        );
    }
}

#[test]
fn malformed_record_data_is_refused() {
    for line in [
        "SVCB 1 svc.example.net port=443 port=444",
        "SVCB 1 svc.example.net key2",
        "SVCB 1 . port=notanumber",
        "SVCB 1 . ipv4hint=2001:db8::1",
        "NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T= A",
        "NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5 A",
        "DNSKEY 256 3 13 !!!not-base64!!!",
        "RRSIG A 13 3 3600 20261301000000 20260801000000 1 . AQ==",
        "DS 3643 13 2",
        "DS 3643 13 2 zz",
    ] {
        assert!(rdata("example.com", line).is_err(), "{line}");
    }
}

#[test]
fn parser_no_panic_on_garbage() {
    let mut seed: u32 = 0x2545_f491;
    let mut rng = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    const CH: &[u8] = b"abcXYZ0123 .@\t\n\";()$ORIGIN TTLINSOAANSAAA*";
    for _ in 0..3000 {
        let len = (rng() % 160) as usize;
        let s: String = (0..len)
            .map(|_| CH[(rng() as usize) % CH.len()] as char)
            .collect();
        let _ = parse_zone(&s, "example.com");
    }

    for t in [
        "",
        "@ IN",
        "$ORIGIN",
        "$TTL",
        "x IN A",
        "@ IN SOA",
        "( ( (",
        "\"unterminated",
        "@ IN A 999.999.999.999",
        "@ 99999999999999999999 IN A 1.2.3.4",
    ] {
        let _ = parse_zone(t, "example.com");
    }
}
