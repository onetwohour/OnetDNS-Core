use super::*;
use crate::parse::parse_zone;
use crate::testing::{n, zone};

fn written(zone: &Zone) -> String {
    let mut out = Vec::new();
    zone.write_master_file(false, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn master_file_roundtrip() {
    let z = zone();
    let text = written(&z);
    let z2 = parse_zone(&text, "example.com").expect("재파싱");
    assert_eq!(z.soa(), z2.soa(), "SOA 보존");
    assert_eq!(
        z.axfr_records().len(),
        z2.axfr_records().len(),
        "레코드 수 보존"
    );
    for q in [
        "www.example.com",
        "ftp.example.com",
        "mail.example.com",
        "a.wild.example.com",
    ] {
        let r1 = z.query(&n(q), RecordType::A);
        let r2 = z2.query(&n(q), RecordType::A);
        assert_eq!(r1.rcode, r2.rcode, "{q} rcode");
        assert_eq!(r1.answers.len(), r2.answers.len(), "{q} answers");
    }

    let extra = format!("{text}x.example.com. 60 IN TYPE99 \\# 3 abcdef\n");
    let z3 = parse_zone(&extra, "example.com").expect("RFC3597 파싱");
    let r = z3.query(&n("x.example.com"), RecordType(99));
    assert_eq!(r.answers.len(), 1);
    assert_eq!(
        r.answers[0].rdata,
        RData::Unknown(99, vec![0xab, 0xcd, 0xef])
    );

    let z4 = parse_zone(&written(&z3), "example.com").expect("재직렬화 파싱");
    assert_eq!(
        z4.query(&n("x.example.com"), RecordType(99)).answers.len(),
        1
    );
}

#[test]
fn char_string_roundtrip_is_byte_exact_and_injection_safe() {
    let nasty: Vec<u8> = vec![
        b'a', b'"', b'\\', b'\n', b';', b'(', b')', b' ', 0x00, 0xff, 0x80, b'b',
    ];
    let mut records = zone().axfr_records();
    records.push(Record::new(
        n("evil.example.com"),
        60,
        RData::Txt(vec![nasty.clone(), b"second".to_vec()]),
    ));
    let z = Zone::from_records(records).unwrap();
    let text = written(&z);

    assert!(!text.contains("a\"\\\n"), "원시 개행이 그대로 새면 안 됨");
    assert!(text.contains(r#"a\"\\\010\059\040\041 \000"#), "{text}");

    let z2 = parse_zone(&text, "example.com").expect("nasty TXT 재파싱");
    let ans = z2.query(&n("evil.example.com"), RecordType::TXT).answers;
    assert_eq!(ans.len(), 1);
    match &ans[0].rdata {
        RData::Txt(parts) => {
            assert_eq!(parts.len(), 2);
            assert_eq!(parts[0], nasty, "첫 character-string 바이트 정확 복원");
            assert_eq!(parts[1], b"second");
        }
        other => panic!("TXT 기대, {other:?}"),
    }
}

#[test]
/// A console shows this text, so a value must not read as another one or as nothing.
fn record_data_text_names_every_part() {
    let text = |line: &str| {
        let records = crate::parse::parse_records(line, "example.test.").unwrap();
        rdata_text(&records[0].rdata)
    };
    for (line, expected) in [
        ("@ MX 0 .", "0 ."),
        ("@ TXT \"one two\" \"\" three", r#""one two" "" "three""#),
        (
            "@ HTTPS 1 . alpn=h2,h3 port=8443",
            "1 . alpn=h2,h3 port=8443",
        ),
        (r"@ CNAME a\.b.example.", r"a\.b.example."),
        (r"@ TYPE65280 \# 2 abcd", r"\# 2 abcd"),
    ] {
        assert_eq!(text(line), expected, "{line}");
    }
}

#[test]
fn parses_and_roundtrips_caa() {
    let src = "\
$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
@ IN NS ns1.example.com.
@ IN CAA 0 issue \"letsencrypt.org\"
@ IN CAA 128 iodef \"mailto:sec@example.com\"
";
    let z = parse_zone(src, "example.com").expect("CAA 영역 파싱");
    let r = z.query(&n("example.com"), RecordType::CAA);
    assert_eq!(r.rcode, 0);
    assert_eq!(r.answers.len(), 2);
    let issue = r
        .answers
        .iter()
        .find_map(|a| match &a.rdata {
            RData::Caa { flags, tag, value } if tag.as_ref() == b"issue" => {
                Some((*flags, value.as_ref()))
            }
            RData::Caa { .. } => None,
            _ => panic!("CAA 기대"),
        })
        .expect("issue 태그 레코드");
    assert_eq!(issue, (0u8, b"letsencrypt.org".as_slice()));

    let z2 = parse_zone(&written(&z), "example.com").expect("CAA 재파싱");
    assert_eq!(
        z2.query(&n("example.com"), RecordType::CAA).answers.len(),
        2
    );
}

#[test]
/// Dynamic update results are written to a file and read back in this form; a writer and reader
/// that disagree would change values across one restart.
fn service_binding_parameters_survive_a_text_round_trip() {
    let source = concat!(
        "$ORIGIN rt.test.
",
        "@ 60 IN SOA ns.rt.test. h.rt.test. 1 60 60 3600 60
",
        "@ 60 IN NS ns.rt.test.
",
        "ns 60 IN A 192.0.2.1
",
        "svc 60 IN HTTPS 1 t.rt.test. mandatory=alpn alpn=h2,h3 no-default-alpn ",
        "port=8443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1 ech=AQIDBA== ",
        "key65000=hello
",
        "t 60 IN A 192.0.2.9
",
    );
    let first = parse_zone(source, "rt.test").expect("첫 로드");
    let text = written(&first);
    let second = parse_zone(&text, "rt.test").expect("적어 둔 것을 다시 읽기");

    let params = |zone: &Zone| {
        let answer = zone.query(&n("svc.rt.test"), RecordType::HTTPS);
        match &answer.answers[0].rdata {
            RData::Https { params, .. } => params
                .iter()
                .map(|(key, value)| (*key, value.to_vec()))
                .collect::<Vec<_>>(),
            other => panic!("HTTPS 기대: {other:?}"),
        }
    };
    let before = params(&first);
    assert_eq!(before.len(), 8, "여덟 매개변수가 모두 남아야 합니다");
    assert_eq!(before, params(&second), "왕복하고도 같아야 합니다");
    assert!(
        text.contains("alpn=h2,h3") && text.contains("port=8443"),
        "등록된 키는 이름으로 적어야 합니다: {text}"
    );
}

#[test]
/// Saved zones are read back at restart. Written unescaped, an SOA RNAME whose first label holds
/// a dot gains a label, a DNS-SD instance name with a space splits its line, and a newline byte
/// adds a record of its own.
fn names_in_record_data_survive_a_text_round_trip() {
    let source = r#"$ORIGIN rt.test.
@ 60 IN SOA ns.rt.test. john\.doe.rt.test. 1 60 60 3600 60
@ 60 IN NS ns.rt.test.
ns 60 IN A 192.0.2.1
_ipp._tcp 60 IN PTR My\032Printer\.\010x\03260\032IN\032A\032192\.0\.2\.66._ipp._tcp.rt.test.
alias 60 IN CNAME a\;b.rt.test.
mx 60 IN MX 10 a\(b\).rt.test.
_svc._tcp 60 IN SRV 0 0 631 a\"b.rt.test.
svc 60 IN HTTPS 1 a\@b.rt.test.
naptr 60 IN NAPTR 100 10 "S" "SIP+D2U" "" a\$b.rt.test.
dn 60 IN DNAME a\\b.rt.test.
sub 60 IN NS a\.b.rt.test.
"#;
    let first = parse_zone(source, "rt.test").expect("첫 로드");
    let text = written(&first);
    let second = parse_zone(&text, "rt.test").expect("적어 둔 것을 다시 읽기");

    let records = |zone: &Zone| {
        zone.axfr_records()
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
    };
    assert_eq!(
        records(&first).len(),
        11,
        "원본의 레코드가 모두 읽혀야 합니다"
    );
    assert_eq!(
        records(&first),
        records(&second),
        "적어 둔 영역이 원본과 달라졌습니다: {text}"
    );
}
