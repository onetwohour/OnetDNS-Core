use super::needs_no_quotes;
use crate::{parse_records, record_to_master_line};
use onetdns_proto::{Name, RData, Record};

fn record(priority: u16, params: &[(u16, &[u8])]) -> Record {
    Record::new(
        Name::from_str("svc.rt.test").unwrap(),
        60,
        RData::Svcb {
            priority,
            target: Name::from_str("t.rt.test").unwrap(),
            params: params
                .iter()
                .map(|&(key, value)| (key, Box::from(value)))
                .collect(),
        },
    )
}

fn round_trip(record: &Record) -> String {
    let line = record_to_master_line(record);
    let read = parse_records(&line, "rt.test").unwrap_or_else(|error| panic!("{line}: {error}"));
    assert_eq!(*read, [record.clone()], "{line}");
    let (_, params) = line.trim_end().split_once("t.rt.test. ").unwrap();
    params.to_string()
}

#[test]
fn an_alpn_identifier_keeps_its_commas_and_bytes() {
    for (wire, text) in [
        (&b"\x02h2\x02h3"[..], "alpn=h2,h3"),
        (b"\x07one,two\x02h2", r#"alpn="one\\,two,h2""#),
        (b"\x05f\\oo,", r#"alpn="f\\\\oo\\,""#),
        (b"\x03a\xffb", r#"alpn="a\255b""#),
        (b"\x03a b", r#"alpn="a b""#),
    ] {
        assert_eq!(round_trip(&record(1, &[(1, wire)])), text);
    }
}

#[test]
fn every_registered_name_reads_and_writes() {
    let template = b"/dns-query{?dns}";
    let params: [(u16, &[u8]); 9] = [
        (0, &[0, 1, 0, 7, 0, 8]),
        (1, b"\x02h2"),
        (2, b""),
        (3, &[0x20, 0xfb]),
        (4, &[192, 0, 2, 1]),
        (5, &[1, 2, 3, 4]),
        (6, &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        (7, template),
        (8, b""),
    ];
    assert_eq!(
        round_trip(&record(1, &params)),
        "mandatory=alpn,dohpath,ohttp alpn=h2 no-default-alpn port=8443 \
         ipv4hint=192.0.2.1 ech=AQIDBA== ipv6hint=2001:db8::1 \
         dohpath=/dns-query{?dns} ohttp"
    );
}

#[test]
fn a_value_its_named_form_cannot_hold_is_written_by_number() {
    for (key, wire, text) in [
        (0, &[0, 3, 0, 1][..], r#"key0="\000\003\000\001""#),
        (0, &[0], r#"key0="\000""#),
        (1, b"", "key1"),
        (1, b"\x05h2", r#"key1="\005h2""#),
        (1, b"\x02h2\0", r#"key1="\002h2\000""#),
        (2, b"x", "key2=x"),
        (3, &[1], r#"key3="\001""#),
        (4, &[192, 0, 2], r#"key4="\192\000\002""#),
        (5, b"", "key5"),
        (8, b"x", "key8=x"),
        (65000, b"hello", "key65000=hello"),
        (65000, b"", "key65000"),
    ] {
        assert_eq!(round_trip(&record(0, &[(key, wire)])), text);
    }
}

#[test]
fn keys_that_do_not_rise_have_no_text() {
    let written = |wire: &[u8]| super::write_params(wire, &mut String::new());
    assert_eq!(written(&[0, 2, 0, 0, 0, 8, 0, 0]), Some(()));
    assert_eq!(written(&[0, 8, 0, 0, 0, 8, 0, 0]), None);
    assert_eq!(written(&[0, 8, 0, 0, 0, 2, 0, 0]), None);
}

#[test]
fn a_value_goes_bare_unless_a_character_would_end_it() {
    let bare: Vec<u8> = (0..=255).filter(needs_no_quotes).collect();
    let printable = b"!#$%&'*+,-./0123456789:<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~";
    assert_eq!(bare, printable);
}

#[test]
fn a_named_value_out_of_form_is_refused() {
    let reads = |param: &str| parse_records(&format!("@ 60 SVCB 1 . {param}"), "rt.test").is_ok();
    assert!(reads("alpn=h2 ohttp"));
    for param in [
        "alpn",
        "alpn=h2,,h3",
        "alpn=h2 ohttp=x",
        "dohpath",
        "port=http",
        "port=+53",
        "ipv4hint=2001:db8::1",
        "ech=*",
        "mandatory=what alpn=h2",
        "what=1",
        "key+65000=x",
    ] {
        assert!(!reads(param), "{param}");
    }
}
