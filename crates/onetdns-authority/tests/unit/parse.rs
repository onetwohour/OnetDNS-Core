use super::*;
use std::net::Ipv4Addr;

/// An editor's BOM must not swallow the first record.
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
/// In a zone file named after another name, the file name is not the first record's owner.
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
/// An RRset has one TTL, the smallest, so the default would shorten that of the records the new
/// one joins.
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
/// The zone writer ends each name in a dot, and writes a backslash in a label as two.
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
fn parse_ttl_suffixes() {
    assert_eq!(parse_ttl("3600").unwrap(), 3600);
    assert_eq!(parse_ttl("1h").unwrap(), 3600);
    assert_eq!(parse_ttl("1d").unwrap(), 86_400);
    assert_eq!(parse_ttl("1h30m").unwrap(), 5400);
    assert!(parse_ttl("xx").is_err());
}

#[test]
fn tokenize_quoted_txt() {
    let t = tokenize(r#"@ IN TXT "hello world" "more""#);
    assert_eq!(t, vec!["@", "IN", "TXT", "hello world", "more"]);
}

#[test]
/// Grouping parentheses go, but quoted and escaped ones are part of the string.
fn txt_keeps_quoted_and_escaped_parentheses() {
    let records = parse_records("note TXT ( \"a (b)\" c\\(d )\n", "example.test.").unwrap();
    assert_eq!(
        records[0].rdata,
        RData::Txt(vec![b"a (b)".to_vec(), b"c(d".to_vec()])
    );
}

#[test]
fn unescape_roundtrips_decimal_and_char_escapes() {
    assert_eq!(unescape_char_string(r"a\010b"), vec![b'a', 10, b'b']);
    assert_eq!(unescape_char_string(r#"\"\\"#), vec![b'"', b'\\']);
    assert_eq!(unescape_char_string(r"\255"), vec![0xff]);
    assert_eq!(unescape_char_string("plain"), b"plain".to_vec());
}

/// Unable to read ZONEMD, a zone published with it could not be loaded at all, and digest
/// checks would be unusable.
#[test]
fn zonemd_presentation_parses_to_wire() {
    let origin = Name::from_str("example").unwrap();
    let digest = "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c";
    let line = format!("ZONEMD 2018031900 1 1 {} {}", &digest[..48], &digest[48..]);
    let RData::Unknown(63, wire) = parse_rdata("ZONEMD", &tokenize(&line)[1..], &origin).unwrap()
    else {
        panic!("ZONEMD는 타입 번호와 원래 바이트로 담긴다");
    };
    assert_eq!(&wire[..4], &2018031900u32.to_be_bytes());
    assert_eq!(&wire[4..6], &[1, 1]);
    assert_eq!(wire.len(), 6 + 48);
    assert!(parse_rdata("ZONEMD", &tokenize("ZONEMD 1 1 1 00ff")[1..], &origin).is_err());

    let text = format!(
        "$ORIGIN example.\n@ 86400 IN SOA ns1 admin 2018031900 1800 900 604800 86400\n@ 86400 IN NS ns1\nns1 3600 IN A 203.0.113.63\n@ 86400 IN ZONEMD 2018031900 1 1 (\n {}\n {} )\n",
        &digest[..48],
        &digest[48..]
    );
    parse_zone(&text, "example").expect("괄호로 나눈 ZONEMD가 든 영역");
}

/// An empty non-terminal's NSEC3 lists no types, and a presigned zone has one for every such
/// name.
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

/// A presigned NSEC3 zone signs its NSEC3PARAM and lists it in the apex bitmap, as a DANE
/// zone does TLSA; unread, the zone does not load.
#[test]
fn signatures_and_bitmaps_read_every_registered_type() {
    let origin = Name::from_str("example").unwrap();
    let pr = |line: &str| {
        parse_rdata(
            line.split(' ').next().unwrap(),
            &tokenize(line)[1..],
            &origin,
        )
    };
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
    let origin = Name::from_str("example.com").unwrap();
    for line in ["TLSA 3 1 1 €a", "SSHFP 4 2 €a", "TYPE99 \\# 2 €a"] {
        let toks = tokenize(line);
        let _ = parse_rdata(line.split(' ').next().unwrap(), &toks[1..], &origin);
    }
}

/// Kept as bytes, an SOA would leave its zone without one and a CNAME would not be followed.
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
    let origin = Name::from_str("example.test").unwrap();
    for line in [
        "A \\# 3 C00002",
        "A \\# 5 C000020100",
        "CNAME \\# 2 C000",
        "MX \\# 4 000A C000",
        "TYPE17 \\# 3 C00000",
    ] {
        let toks = tokenize(line);
        let parsed = parse_rdata(line.split(' ').next().unwrap(), &toks[1..], &origin);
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

/// Unquoted, `\#` starts the generic form; quoted, it is a string like any other.
#[test]
fn a_quoted_generic_token_is_text() {
    let records = parse_records("note TXT \"\\#\" 4\n", "example.test.").unwrap();
    assert_eq!(
        records[0].rdata,
        RData::Txt(vec![b"#".to_vec(), b"4".to_vec()])
    );
}

/// Pins each type's token layout in one place.
#[test]
#[expect(clippy::too_many_lines)]
fn typed_rdata_zone_parse() {
    let origin = Name::from_str("example.com").unwrap();
    let pr = |line: &str| {
        parse_rdata(
            line.split(' ').next().unwrap(),
            &tokenize(line)[1..],
            &origin,
        )
    };

    assert!(matches!(
        pr("TLSA 3 1 1 abcdef").unwrap(),
        RData::Tlsa {
            usage: 3,
            selector: 1,
            matching: 1,
            ..
        }
    ));

    assert!(matches!(
        pr("SSHFP 4 2 001122").unwrap(),
        RData::Sshfp {
            algorithm: 4,
            fp_type: 2,
            ..
        }
    ));

    let n = pr(r#"NAPTR 100 10 "U" "E2U+sip" "!regexp!" _sip.example.com"#).unwrap();
    assert!(matches!(
        n,
        RData::Naptr(ref naptr) if naptr.order == 100 && naptr.preference == 10
    ));

    assert!(matches!(
        pr(r#"URI 10 1 "https://ex.com/""#).unwrap(),
        RData::Uri {
            priority: 10,
            weight: 1,
            ..
        }
    ));

    let s = pr("SVCB 1 svc.example.net port=443").unwrap();
    match s {
        RData::Svcb {
            priority, params, ..
        } => {
            assert_eq!(priority, 1);
            assert_eq!(params[0].0, 3);
            assert_eq!(params[0].1.as_ref(), [0x01, 0xbb]);
        }
        _ => panic!("SVCB 기대"),
    }
    assert!(matches!(
        pr("HTTPS 0 svc.example.net").unwrap(),
        RData::Https { priority: 0, .. }
    ));

    let reordered = pr("SVCB 1 svc.example.net port=443 alpn=h2").unwrap();
    assert!(matches!(
        reordered,
        RData::Svcb {
            params,
            ..
        } if params.iter().map(|(key, _)| *key).collect::<Vec<_>>() == vec![1, 3]
    ));
    assert!(pr("SVCB 1 svc.example.net port=443 port=444").is_err());
    assert!(pr("SVCB 1 svc.example.net key2").is_err());

    // Registered keys and their value formats from RFC 9460, each checked down to wire bytes.
    let full = pr("HTTPS 1 svc.example.net alpn=h2,h3 port=8443 ipv4hint=192.0.2.1,192.0.2.2")
        .expect("등록된 키를 읽어야 합니다");
    match full {
        RData::Https { params, .. } => {
            let by_key = |k: u16| {
                params
                    .iter()
                    .find(|(key, _)| *key == k)
                    .map(|(_, v)| v.to_vec())
                    .unwrap_or_default()
            };
            assert_eq!(by_key(1), b"h2h3", "alpn은 길이 프리픽스가 붙는다");
            assert_eq!(by_key(3), vec![0x20, 0xfb], "port는 2바이트 정수다");
            assert_eq!(by_key(4), vec![192, 0, 2, 1, 192, 0, 2, 2]);
        }
        other => panic!("HTTPS 기대: {other:?}"),
    }

    // A comma inside an item is escaped; unescaping first would mix it with separators.
    match pr(r"SVCB 1 . alpn=one\\,two").expect("막은 쉼표") {
        RData::Svcb { params, .. } => {
            assert_eq!(params[0].1.as_ref(), b"one,two");
        }
        other => panic!("SVCB 기대: {other:?}"),
    }

    // Values of unregistered keys are character-strings, not hex.
    match pr("SVCB 1 . key65000=hello").expect("미등록 키") {
        RData::Svcb { params, .. } => assert_eq!(params[0].1.as_ref(), b"hello"),
        other => panic!("SVCB 기대: {other:?}"),
    }

    assert!(pr("SVCB 1 . port=notanumber").is_err());
    assert!(pr("SVCB 1 . ipv4hint=2001:db8::1").is_err());

    // RFC 4034 DNSSEC presentation formats. Without them presigned zones cannot load, leaving
    // online signing as the only option. Wire bytes are checked against BIND.
    match pr("DNSKEY 256 3 13 AQIDBA==").expect("DNSKEY") {
        RData::Unknown(48, wire) => {
            assert_eq!(wire, vec![0x01, 0x00, 3, 13, 1, 2, 3, 4]);
        }
        other => panic!("DNSKEY 기대: {other:?}"),
    }
    match pr("CDNSKEY 257 3 13 AQIDBA==").expect("CDNSKEY") {
        RData::Unknown(60, wire) => assert_eq!(wire[..4], [0x01, 0x01, 3, 13]),
        other => panic!("CDNSKEY 기대: {other:?}"),
    }
    match pr("CDS 12345 13 2 0123").expect("CDS") {
        RData::Unknown(59, wire) => assert_eq!(wire, vec![0x30, 0x39, 13, 2, 0x01, 0x23]),
        other => panic!("CDS 기대: {other:?}"),
    }
    match pr("RRSIG A 13 3 3600 20260901000000 20260801000000 12345 sec.test. AQIDBA==")
        .expect("RRSIG")
    {
        RData::Unknown(46, wire) => {
            assert_eq!(wire[..2], [0, 1], "덮는 종류는 A(1)");
            assert_eq!(wire[2..4], [13, 3], "알고리즘과 라벨 수");
            assert_eq!(wire[4..8], 3600u32.to_be_bytes(), "원래 수명");
            assert_eq!(
                u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]),
                1_788_220_800,
                "20260901000000은 1970년 기준 1788220800초"
            );
            assert_eq!(wire[16..18], [0x30, 0x39], "키 태그");
        }
        other => panic!("RRSIG 기대: {other:?}"),
    }
    match pr("NSEC next.sec.test. A AAAA RRSIG NSEC").expect("NSEC") {
        RData::Unknown(47, wire) => {
            // The bitmap follows the name: window 0, length 6, A(1) AAAA(28) RRSIG(46)
            // NSEC(47).
            let bitmap = &wire[wire.len() - 8..];
            assert_eq!(bitmap, [0x00, 0x06, 0x40, 0x00, 0x00, 0x08, 0x00, 0x03]);
        }
        other => panic!("NSEC 기대: {other:?}"),
    }
    match pr("NSEC3PARAM 1 0 0 aabbcc").expect("NSEC3PARAM") {
        RData::Unknown(51, wire) => {
            assert_eq!(wire, vec![1, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc]);
        }
        other => panic!("NSEC3PARAM 기대: {other:?}"),
    }
    match pr("NSEC3PARAM 1 0 0 -").expect("소금 없음") {
        RData::Unknown(51, wire) => assert_eq!(wire, vec![1, 0, 0, 0, 0]),
        other => panic!("NSEC3PARAM 기대: {other:?}"),
    }
    match pr("NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T A RRSIG").expect("NSEC3") {
        RData::Unknown(50, wire) => {
            assert_eq!(wire[..5], [1, 1, 0, 0, 3], "해시·플래그·반복·소금 길이");
            assert_eq!(wire[8], 20, "SHA-1 해시는 20바이트");
            assert_eq!(wire[9..11], [0x66, 0x6f], "base32hex를 푼 앞 두 바이트");
            assert_eq!(wire[wire.len() - 8..], [0, 6, 0x40, 0, 0, 0, 0, 2]);
        }
        other => panic!("NSEC3 기대: {other:?}"),
    }
    // A hash has one spelling, as the validator reads it: no padding, no stray bits.
    assert!(pr("NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T= A").is_err());
    assert!(pr("NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5 A").is_err());
    // Unknown types must go into the bitmap as TYPEnnn.
    assert!(pr("NSEC next.sec.test. A TYPE300").is_ok());
    assert!(pr("DNSKEY 256 3 13 !!!not-base64!!!").is_err());
    assert!(pr("RRSIG A 13 3 3600 20261301000000 20260801000000 1 . AQ==").is_err());

    match pr("DS 3643 13 2 20e3e957e3b70393").unwrap() {
        RData::Unknown(43, wire) => {
            assert_eq!(&wire[0..2], &3643u16.to_be_bytes());
            assert_eq!(wire[2], 13);
            assert_eq!(wire[3], 2);
            assert_eq!(
                &wire[4..],
                &[0x20, 0xe3, 0xe9, 0x57, 0xe3, 0xb7, 0x03, 0x93]
            );
        }
        other => panic!("DS를 TYPE43 opaque로 기대: {other:?}"),
    }
    assert!(pr("DS 3643 13 2").is_err(), "다이제스트 누락 거부");
    assert!(pr("DS 3643 13 2 zz").is_err(), "16진수 오류 거부");
}

/// Zone text can be uploaded through the control plane, so this parser sits on a trust
/// boundary.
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
