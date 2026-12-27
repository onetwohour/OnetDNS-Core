//! Master file text for records and zones; `parse_zone` reads it back.

use onetdns_core::to_hex;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::Zone;

impl Zone {
    /// Writes the zone as master file text, for persisting dynamic updates. Names are sorted, so
    /// the same zone always gives the same text and a file comparison shows whether it changed.
    pub fn to_master_file(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("$ORIGIN {}\n", self.origin));
        out.push_str(";; File in which OnetDNS saves dynamic DNS updates. Keep the format when editing it by hand.\n");
        let soa = self.soa_record();
        out.push_str(&record_to_master_line(&soa));
        let mut names: Vec<&[u8]> = self.records.keys().collect();
        names.sort();
        for n in names {
            let Some(owner) = Name::from_uncompressed_wire(n) else {
                continue;
            };
            for r in self.records_for_key(n).unwrap_or_default() {
                if r.rtype() != RecordType::SOA {
                    if let Some(record) = r.materialize(&owner, &self.aaaa_arena, &self.other_arena)
                    {
                        out.push_str(&record_to_master_line(&record));
                    }
                }
            }
        }
        out
    }
}

/// Parameters are written by number, not name, so keys this server does not interpret survive the
/// round trip.
fn svcb_text(priority: u16, target: &Name, params: &[(u16, Box<[u8]>)]) -> String {
    let mut s = format!("{priority} {target}");
    for (key, val) in params {
        s.push(' ');
        s.push_str(&svcb_param_text(*key, val));
    }
    s
}

/// One SvcParam in RFC 9460 presentation format, matching what the parser reads: dynamic update
/// results are written to a file and read back. Values with unknown meaning are written as keyNNNNN
/// with a character-string, preserving the original bytes.
fn svcb_param_text(key: u16, wire: &[u8]) -> String {
    fn prefixed_list(wire: &[u8]) -> Option<String> {
        let mut items = Vec::new();
        let mut i = 0;
        while i < wire.len() {
            let len = *wire.get(i)? as usize;
            let end = i.checked_add(1)?.checked_add(len)?;
            let item = wire.get(i + 1..end)?;
            items.push(
                String::from_utf8(item.to_vec())
                    .ok()?
                    .replace('\\', "\\\\")
                    .replace(',', "\\,"),
            );
            i = end;
        }
        (!items.is_empty()).then(|| items.join(","))
    }
    fn addresses(wire: &[u8], width: usize, render: impl Fn(&[u8]) -> String) -> Option<String> {
        if wire.is_empty() || wire.len() % width != 0 {
            return None;
        }
        Some(wire.chunks(width).map(render).collect::<Vec<_>>().join(","))
    }

    let rendered = match key {
        0 if wire.len() % 2 == 0 && !wire.is_empty() => Some(
            wire.chunks(2)
                .map(|pair| svcb_key_name(u16::from_be_bytes([pair[0], pair[1]])))
                .collect::<Vec<_>>()
                .join(","),
        ),
        1 => prefixed_list(wire),
        2 if wire.is_empty() => return "no-default-alpn".to_string(),
        3 if wire.len() == 2 => Some(u16::from_be_bytes([wire[0], wire[1]]).to_string()),
        4 => addresses(wire, 4, |o| {
            std::net::Ipv4Addr::new(o[0], o[1], o[2], o[3]).to_string()
        }),
        5 if !wire.is_empty() => Some(base64_encode(wire)),
        6 => addresses(wire, 16, |o| {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(o);
            std::net::Ipv6Addr::from(octets).to_string()
        }),
        _ => None,
    };
    match rendered {
        Some(text) => format!("{}={}", svcb_key_name(key), text),
        None if wire.is_empty() => svcb_key_name(key),
        None => format!("{}={}", svcb_key_name(key), escape_char_string(wire)),
    }
}

/// keyNNNNN for keys not in the registry.
fn svcb_key_name(key: u16) -> String {
    match key {
        0 => "mandatory".to_string(),
        1 => "alpn".to_string(),
        2 => "no-default-alpn".to_string(),
        3 => "port".to_string(),
        4 => "ipv4hint".to_string(),
        5 => "ech".to_string(),
        6 => "ipv6hint".to_string(),
        other => format!("key{other}"),
    }
}

/// The ech value uses this form.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// Quotes and escapes for master files: backslash before quotes and backslashes, three-digit
/// decimal escapes for bytes outside printable ASCII and for comment and parenthesis characters,
/// which not every reader takes as part of a quoted string.
fn escape_char_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() + 2);
    s.push('"');
    for &b in bytes {
        match b {
            b'"' | b'\\' => {
                s.push('\\');
                s.push(b as char);
            }
            0x20..=0x7e if b != b';' && b != b'(' && b != b')' => s.push(b as char),
            _ => {
                s.push('\\');
                let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:03}"));
            }
        }
    }
    s.push('"');
    s
}

/// One record as `owner TTL IN type data` and a line end. The owner ends in a dot: a relative name
/// would read back as a different name depending on the origin.
pub fn record_to_master_line(r: &Record) -> String {
    let rtype = match &r.rdata {
        RData::Unknown(number, _) => format!("TYPE{number}").into(),
        known => known.record_type().text(),
    };
    format!("{} {} IN {rtype} {}\n", r.name, r.ttl, rdata_text(&r.rdata))
}

/// The data as master files have it. Names are absolute and keep their case: an SVCB target is
/// signed as written. Types this server does not interpret are in generic form, so the round trip
/// is lossless.
pub fn rdata_text(rdata: &RData) -> String {
    match rdata {
        RData::A(ip) => ip.to_string(),
        RData::Aaaa(ip) => ip.to_string(),
        RData::Ns(n) | RData::Cname(n) | RData::Dname(n) | RData::Ptr(n) => n.to_string(),
        RData::Mx {
            preference,
            exchange,
        } => format!("{preference} {exchange}"),
        RData::Txt(parts) => parts
            .iter()
            .map(|p| escape_char_string(p))
            .collect::<Vec<_>>()
            .join(" "),
        RData::Soa(s) => format!(
            "{} {} {} {} {} {} {}",
            s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
        ),
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("{priority} {weight} {port} {target}"),
        RData::Caa { flags, tag, value } => format!(
            "{flags} {} {}",
            escape_char_string(tag),
            escape_char_string(value)
        ),
        RData::Tlsa {
            usage,
            selector,
            matching,
            data,
        } => format!("{usage} {selector} {matching} {}", to_hex(data)),
        RData::Sshfp {
            algorithm,
            fp_type,
            fingerprint,
        } => format!("{algorithm} {fp_type} {}", to_hex(fingerprint)),
        RData::Naptr(naptr) => format!(
            "{} {} {} {} {} {}",
            naptr.order,
            naptr.preference,
            escape_char_string(&naptr.flags),
            escape_char_string(&naptr.services),
            escape_char_string(&naptr.regexp),
            naptr.replacement
        ),
        RData::Uri {
            priority,
            weight,
            target,
        } => format!("{priority} {weight} {}", escape_char_string(target)),
        RData::Svcb {
            priority,
            target,
            params,
        }
        | RData::Https {
            priority,
            target,
            params,
        } => svcb_text(*priority, target, params),
        RData::Unknown(_, raw) => format!("\\# {} {}", raw.len(), to_hex(raw)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_zone;
    use crate::testing::{n, zone};

    #[test]
    fn master_file_roundtrip() {
        let z = zone();
        let text = z.to_master_file();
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

        let z4 = parse_zone(&z3.to_master_file(), "example.com").expect("재직렬화 파싱");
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
        let text = z.to_master_file();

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

        let z2 = parse_zone(&z.to_master_file(), "example.com").expect("CAA 재파싱");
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
        let text = first.to_master_file();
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
        let text = first.to_master_file();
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
}
