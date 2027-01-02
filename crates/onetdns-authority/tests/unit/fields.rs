use onetdns_core::fuzz::{havoc, Rng};
use onetdns_proto::master_file;

use super::*;

const WRITTEN: [&str; 30] = [
    "A 192.0.2.1",
    "AAAA 2001:db8::1",
    "NS ns1.example.",
    r"CNAME a\.b.example.",
    "DNAME .",
    r"PTR My\032Printer.example.",
    r"SOA ns.example. john\.doe.example. 4294967295 1 2 3 4",
    "MX 10 mail.example.",
    r#"TXT "a b" "" "\"\\\059\255""#,
    "SRV 0 65535 5060 sip.example.",
    r#"NAPTR 100 10 "U" "E2U+sip" "!^.*$!sip:x@example!" ."#,
    r#"URI 10 1 "https://example/""#,
    r#"CAA 128 "issue" "ca.example\059 policy=ev""#,
    "TLSA 3 1 1 abcdef",
    "SSHFP 4 2 001122",
    "SVCB 0 svc.example.",
    "HTTPS 1 . alpn=h2,h3 port=8443 key65000=x",
    "DS 3643 13 2 20e3e957e3b70393",
    "CDS 0 0 0 00",
    "DNSKEY 256 3 13 AQIDBA==",
    "CDNSKEY 257 3 13 AQID",
    "RRSIG TYPE65280 13 2 3600 21060207062815 19700101000000 12345 example. AQIDBAU=",
    "NSEC next.example. A NS SOA RRSIG NSEC CAA TYPE65280",
    "NSEC example.",
    "NSEC3 1 1 0 aabbcc cpnmu0be4e8o6pj9rgcsnj4ej6a6al5t A RRSIG",
    "NSEC3 1 0 0 - cpnmu0be4e8o6pj9rgcsnj4ej6a6al5t",
    "NSEC3PARAM 1 0 0 aabbcc",
    "NSEC3PARAM 1 0 0 -",
    "ZONEMD 2018031900 1 1 c68090d90a7aed716bc459f9",
    r"TYPE65280 \# 3 abcdef",
];

fn typed(line: &str) -> (RecordType, &str) {
    let (rtype, text) = line.split_once(' ').unwrap();
    (RecordType::from_name(rtype).unwrap(), text)
}

fn wire_of(rtype: RecordType, text: &str) -> Result<Vec<u8>, String> {
    let mut wire = Vec::new();
    read(
        rtype,
        &master_file::fields(text).unwrap(),
        b"\x06origin\0",
        &mut wire,
    )?;
    Ok(wire)
}

fn text_of(rtype: RecordType, wire: &[u8]) -> String {
    let mut text = String::new();
    write(rtype, wire, &mut text);
    text
}

#[test]
fn every_type_is_written_as_it_is_read() {
    for line in WRITTEN {
        let (rtype, text) = typed(line);
        let wire = wire_of(rtype, text).unwrap_or_else(|error| panic!("{line}: {error}"));
        assert_eq!(text_of(rtype, &wire), text);
    }
    let listed = |rtype| WRITTEN.iter().any(|line| typed(line).0 == rtype);
    for rtype in (0..=u16::MAX).map(RecordType) {
        assert!(layout(rtype).is_empty() || listed(rtype), "{rtype:?}");
    }
}

#[test]
fn quoted_text_escapes_what_does_not_print() {
    let mut out = String::new();
    push_quoted(b"\x1f ~\x7f\xff", &mut out);
    assert_eq!(out, r#""\031 ~\127\255""#);
}

#[test]
fn any_bytes_read_back_as_they_were() {
    let mut rng = Rng::new(0x4649_454c_4453_0001);
    let mut generic = 0;
    for _ in 0..2_000 {
        for line in WRITTEN {
            let (rtype, text) = typed(line);
            let wire = havoc(&mut rng, &wire_of(rtype, text).unwrap());
            let text = text_of(rtype, &wire);
            assert_eq!(wire_of(rtype, &text).as_ref(), Ok(&wire), "{text}");
            generic += u32::from(text.starts_with(r"\#"));
        }
    }
    assert!((2_000..50_000).contains(&generic), "{generic}");
}

#[test]
fn a_relative_name_is_under_the_origin_wherever_it_stands() {
    for (line, written) in [
        ("MX 5 mail", "5 mail.origin."),
        (
            "SOA @ host 1 1h 5m 1w 60",
            "origin. host.origin. 1 3600 300 604800 60",
        ),
        ("SVCB 1 @ port=53", "1 origin. port=53"),
        ("NSEC a A", "a.origin. A"),
        ("SVCB 1 . port=53 alpn=\"h2\"", "1 . alpn=h2 port=53"),
        ("TXT a\"b c\"d", "\"ab cd\""),
        ("DS 1 13 2 AB C D", "1 13 2 abcd"),
        ("DNSKEY 256 3 13 AQ ID BA==", "256 3 13 AQIDBA=="),
        ("NSEC a RRSIG A TYPE1 A", "a.origin. A RRSIG"),
        (
            "RRSIG A 13 2 1h 1 2 3 @ AQID",
            "A 13 2 3600 19700101000001 19700101000002 3 origin. AQID",
        ),
    ] {
        let (rtype, text) = typed(line);
        let wire = wire_of(rtype, text).unwrap_or_else(|error| panic!("{line}: {error}"));
        assert_eq!(text_of(rtype, &wire), written, "{line}");
    }
}

#[test]
fn text_out_of_form_is_refused() {
    for line in [
        "A 192.0.2",
        "A +1.2.3.4",
        "MX 65536 mail",
        "MX 10",
        "NS \"ns1\"",
        "NS a..b",
        "TXT \"open",
        "TXT",
        "CAA 0 issue",
        "CAA 0 issue ca. example",
        "TLSA 3 1 1",
        "TLSA 3 1 1 abc",
        "DS 1 13 2 \"\"",
        "NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T= A",
        "NSEC a NOTATYPE",
        "RRSIG A 13 2 1 20260229000000 1 3 . AQID",
        "RRSIG A 13 2 1 21060207062816 1 3 . AQID",
        "ZONEMD 1 1 1 00ff",
        "SVCB 1 . port=\"53",
        r"A \# 4",
        r"A \# 5 c0000201",
        r"A \# 4 c000020",
        r"TYPE65280 abcdef",
    ] {
        let (rtype, text) = line.split_once(' ').unwrap_or((line, ""));
        let read = wire_of(RecordType::from_name(rtype).unwrap(), text);
        assert!(read.is_err(), "{line}: {read:?}");
    }
    let long = format!("TXT {}", "x".repeat(256));
    let (rtype, text) = typed(&long);
    assert!(wire_of(rtype, text).is_err());
    assert!(wire_of(rtype, &text[1..]).is_ok());
}

#[test]
fn no_number_has_a_sign() {
    let times_as_seconds = "RRSIG A 13 2 1 4294967295 0 3 . AQID";
    for line in WRITTEN.into_iter().chain([times_as_seconds]) {
        let (rtype, text) = typed(line);
        let words: Vec<&str> = text.split(' ').collect();
        for (at, word) in words.iter().enumerate() {
            if word.bytes().all(|byte| byte.is_ascii_digit()) {
                let (before, after) = (words[..at].join(" "), words[at + 1..].join(" "));
                let read = |sign| wire_of(rtype, &format!("{before} {sign}{word} {after}"));
                assert!(read("").is_ok() && read("+").is_err(), "{line}: {word}");
            }
        }
    }
}

#[test]
fn seconds_take_units_and_no_overflow() {
    for (text, expected) in [
        ("3600", Some(3600)),
        ("1h", Some(3600)),
        ("1D", Some(86_400)),
        ("1h30m", Some(5400)),
        ("1h30", Some(3630)),
        ("2w3d", Some(1_468_800)),
        ("4294967295", Some(u32::MAX)),
        ("4294967296", None),
        ("99999999999999999999", None),
        ("7102w", None),
        ("4294967295s1s", None),
        ("", None),
        ("h", None),
        ("1hh", None),
        ("+5", None),
        ("1/", None),
        ("1:", None),
        ("1x", None),
        ("AAAA", None),
    ] {
        assert_eq!(seconds(text), expected, "{text}");
    }
}

#[test]
fn a_set_of_types_has_one_bitmap() {
    assert!(type_windows(&[0, 1, 0x40, 1, 2, 0, 1]).is_some());
    for (case, raw) in [
        ("같은 창이 두 번", &[0, 1, 0x40, 0, 1, 0x40][..]),
        ("줄어드는 창 번호", &[1, 1, 0x40, 0, 1, 0x40]),
        ("0으로 끝나는 창", &[0, 2, 0x40, 0]),
        ("빈 창", &[0, 0]),
        ("잘린 창", &[0, 2, 0x40]),
        ("33바이트 창", &[&[0, 33][..], &[1; 33]].concat()),
    ] {
        assert!(type_windows(raw).is_none(), "{case}을 받았습니다");
    }
}
