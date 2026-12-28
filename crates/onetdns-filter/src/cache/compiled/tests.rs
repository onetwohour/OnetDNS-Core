use super::*;
use onetdns_core::{
    BlockResponse, ClientInfo, CnameTarget, FilterEngine, FilterVerdict, RewriteTarget, Transport,
};
use onetdns_proto::{Name, RData};
use sha2::Digest;

use crate::cache::codec::MAX_STRING_BYTES;
use crate::cache::seal::tag_of;
use crate::engine::{
    ClientCond, ClientRule, LocalZoneAction, LocalZoneSet, RegexRule, RewriteValue, RpzIpRule,
    StaticZone,
};

fn client() -> ClientInfo<'static> {
    ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    }
}

fn verdict(parts: EngineParts, name: &str, rtype: RecordType) -> String {
    let engine = crate::BlockEngine::new(parts, BlockResponse::NxDomain);
    let name = Name::from_str(name).unwrap();
    format!("{:?}", engine.verdict(&name, rtype, &client()))
}

#[test]
fn engine_cache_roundtrip_preserves_domain_and_typed_verdicts() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix_src("blocked.example", 0);
    parts.allow.add_exact_src("ok.blocked.example", 1);
    let mut typed = DomainSet::default();
    typed.add_suffix("typed.example");
    parts.typed_block.push((RecordType::AAAA, typed));
    parts.regex_allow.push("^safe\\.".into());
    parts.sources = vec!["block.txt".into(), "allow.txt".into()];
    parts.report.rules_total = 3;

    let fingerprint = [7; 32];
    let encoded = encode_engine_cache(&mut parts, fingerprint).unwrap();
    assert_eq!(&encoded[8..12], &tag_of(LAYOUT));
    let restored = decode_engine_cache(&encoded, fingerprint).unwrap();
    assert_eq!(
        verdict(restored, "typed.example", RecordType::AAAA),
        "Block(NxDomain)"
    );

    let restored = decode_engine_cache(&encoded, fingerprint).unwrap();
    assert_eq!(
        verdict(restored, "ok.blocked.example", RecordType::A),
        "Allow"
    );
}

#[test]
/// If they were dropped or read into another set, a restarted server would answer names it was
/// told not to answer.
fn engine_cache_roundtrip_keeps_noresponse_rules() {
    let mut parts = EngineParts::default();
    parts.no_response.add_suffix_src("quiet.example", 0);
    parts.regex_no_response.push("^scan[0-9]+\\.".into());
    parts.rpz_ip.push(RpzIpRule::new(
        "192.0.2.0/24".parse().unwrap(),
        FilterVerdict::Drop,
        0,
    ));
    parts.sources = vec!["quiet.txt".into()];

    let encoded = encode_engine_cache(&mut parts, [4; 32]).unwrap();
    let restored = decode_engine_cache(&encoded, [4; 32]).unwrap();
    assert!(
        matches!(
            restored.rpz_ip.first().map(|rule| &rule.verdict),
            Some(FilterVerdict::Drop)
        ),
        "무응답 판정이 왕복에서 바뀌었습니다"
    );
    let engine = crate::BlockEngine::new(restored, BlockResponse::NxDomain);
    let ask = |q: &str| engine.explain(&Name::from_str(q).unwrap(), RecordType::A, &client());
    let quiet = ask("www.quiet.example");
    assert!(matches!(quiet.verdict, FilterVerdict::Drop), "{quiet:?}");
    assert_eq!(quiet.source.as_deref(), Some("quiet.txt"));
    assert!(matches!(ask("scan9.example").verdict, FilterVerdict::Drop));
    assert!(
        matches!(ask("other.example").verdict, FilterVerdict::Allow),
        "대조군이 무효입니다: 규칙에 없는 이름이 막혔습니다"
    );
}

#[test]
/// Without each rule's zone a restarted server would let a later zone's rule win over an earlier
/// one, and a zone read after the cache would rank with the cached ones.
fn engine_cache_roundtrip_keeps_rpz_zones() {
    let mut parts = EngineParts::default();
    crate::parse_rpz_text(
        "8.0.0.0.10.rpz-ip CNAME .\n*.ns.example.rpz-nsdname CNAME .\n",
        &mut parts,
    );
    crate::parse_rpz_text(
        "32.7.0.0.10.rpz-ip CNAME rpz-passthru.\na.ns.example.rpz-nsdname CNAME *.\n",
        &mut parts,
    );
    let encoded = encode_engine_cache(&mut parts, [5; 32]).unwrap();
    let restored = decode_engine_cache(&encoded, [5; 32]).unwrap();
    let ip_zones: Vec<u32> = restored.rpz_ip.iter().map(|rule| rule.zone).collect();
    let name_zones: Vec<u32> = restored.rpz_nsdname.iter().map(|rule| rule.zone).collect();
    assert_eq!(
        (ip_zones, name_zones, restored.rpz_zones),
        (vec![0, 1], vec![0, 1], 2)
    );
    let engine = crate::BlockEngine::new(restored, BlockResponse::NxDomain);
    let ns = [Name::from_str("a.ns.example.").unwrap()];
    assert!(matches!(
        engine.rpz_ns_verdict(&Name::from_str("www.example.").unwrap(), &ns, &[], []),
        Some(FilterVerdict::Block(BlockResponse::NxDomain))
    ));
}

#[test]
/// If owners, `*.` owners, and the `*` owner were read back into one set, or an action into another
/// trigger, a restarted server would judge RPZ names differently from the one that wrote the cache.
fn engine_cache_roundtrip_keeps_rpz_qname_triggers() {
    let mut parts = EngineParts::default();
    crate::parse_rpz_text(
        "example.test CNAME .
*.example.test CNAME rpz-passthru.
host.test A 192.0.2.1
host.test AAAA 2001:db8::1
nd.test CNAME *.
garden.test CNAME *.walled.example.
* A 192.0.2.9
",
        &mut parts,
    );
    let encoded = encode_engine_cache(&mut parts, [5; 32]).unwrap();
    let restored = decode_engine_cache(&encoded, [5; 32]).unwrap();
    let engine = crate::BlockEngine::new(restored, BlockResponse::NxDomain);
    let ask = |q: &str| {
        format!(
            "{:?}",
            engine.verdict(&Name::from_str(q).unwrap(), RecordType::A, &client())
        )
    };
    assert_eq!(ask("example.test"), "Block(NxDomain)");
    assert_eq!(ask("www.example.test"), "Allow");
    assert_eq!(ask("nd.test"), "Block(NoData)");
    let host = FilterVerdict::Rewrite(RewriteTarget::Records(vec![
        RData::A("192.0.2.1".parse().unwrap()),
        RData::Aaaa("2001:db8::1".parse().unwrap()),
    ]));
    assert_eq!(ask("host.test"), format!("{host:?}"));
    let garden = FilterVerdict::Rewrite(RewriteTarget::Cname(CnameTarget::Wildcard(
        Name::from_str("walled.example").unwrap(),
    )));
    assert_eq!(ask("garden.test"), format!("{garden:?}"));
    let rest = FilterVerdict::Rewrite(RewriteTarget::Records(vec![RData::A(
        "192.0.2.9".parse().unwrap(),
    )]));
    assert_eq!(ask("other.test"), format!("{rest:?}"));
    assert_eq!((engine.block_count(), engine.allow_count()), (2, 1));
}

#[test]
/// Moving one would misread files written earlier.
fn encoded_header_fields_sit_at_pinned_offsets() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("blocked.example");
    let fingerprint = [0x5a; 32];
    let encoded = encode_engine_cache(&mut parts, fingerprint).unwrap();

    assert_eq!(&encoded[..8], MAGIC.as_slice());
    assert_eq!(&encoded[8..12], &tag_of(LAYOUT));
    assert_eq!(&encoded[12..44], &fingerprint);
    let payload_len = u64::from_le_bytes(encoded[44..52].try_into().unwrap()) as usize;
    assert_eq!(payload_len, encoded.len() - HEADER_BYTES);
    let digest: [u8; 32] = Sha256::digest(&encoded[HEADER_BYTES..]).into();
    assert_eq!(&encoded[52..HEADER_BYTES], &digest);
}

#[test]
/// With a different layout the same bytes would be read as different arrays, so the cache is
/// rejected and rebuilt instead.
fn cache_written_with_another_layout_is_rejected() {
    let fingerprint = [0x5a; 32];
    let encoded = encode_engine_cache(&mut EngineParts::default(), fingerprint).unwrap();
    let mut tampered = encoded.clone();
    tampered[8] ^= 0xff;
    assert!(
        decode_engine_cache(&tampered, fingerprint).is_err(),
        "다른 배치로 적힌 캐시를 받아들였습니다"
    );
    assert!(decode_engine_cache(&encoded, fingerprint).is_ok());
}

#[test]
/// Otherwise the hash would not match.
fn streaming_cache_is_byte_identical_to_the_in_memory_encoder() {
    fn parts() -> EngineParts {
        let mut parts = EngineParts::default();
        parts.block.add_suffix_src("blocked.example", 7);
        parts.allow.add_exact_src("safe.blocked.example", 3);
        let mut typed = DomainSet::default();
        typed.add_suffix("typed.example");
        parts.typed_block.push((RecordType::AAAA, typed));
        let mut typed_except = DomainSet::default();
        typed_except.add_exact("except.example");
        parts
            .typed_block_except
            .push((vec![RecordType::A, RecordType::AAAA], typed_except));
        parts.regex_block.push("^ads[0-9]+\\.".into());
        parts.no_response.add_suffix_src("quiet.example", 7);
        parts.regex_no_response.push("^scan[0-9]+\\.".into());
        crate::parse_rpz_text(
            "rpz.example CNAME .\n*.rpz.example A 192.0.2.9\n",
            &mut parts,
        );
        parts.rpz_ip.push(RpzIpRule::new(
            "192.0.2.0/24".parse().unwrap(),
            FilterVerdict::Block(BlockResponse::Custom {
                v4: Some("192.0.2.1".parse().unwrap()),
                v6: Some("2001:db8::1".parse().unwrap()),
            }),
            0,
        ));
        parts.sources = vec!["block.txt".into(), "allow.txt".into()];
        parts
    }

    let fingerprint = [0x3c; 32];
    let expected = encode_engine_cache(&mut parts(), fingerprint).unwrap();
    let mut streamed = std::io::Cursor::new(Vec::new());
    write_engine_cache(&mut parts(), fingerprint, &mut streamed).unwrap();
    assert_eq!(streamed.into_inner(), expected);
}

#[test]
/// Swallowing it would leave a broken file.
fn streaming_cache_propagates_output_failure() {
    struct FailingWriter {
        inner: std::io::Cursor<Vec<u8>>,
        remaining: usize,
    }

    impl Write for FailingWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "injected cache write failure",
                ));
            }
            let count = bytes.len().min(self.remaining);
            self.remaining -= count;
            self.inner.write(&bytes[..count])
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    impl Seek for FailingWriter {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(position)
        }
    }

    let mut parts = EngineParts::default();
    parts.block.add_suffix("blocked.example");
    let mut output = FailingWriter {
        inner: std::io::Cursor::new(Vec::new()),
        remaining: HEADER_BYTES + 8,
    };
    assert!(matches!(
        write_engine_cache(&mut parts, [7; 32], &mut output),
        Err(CacheWriteError::Io(_))
    ));
}

#[test]
fn engine_cache_rejects_wrong_input_truncation_and_every_single_byte_corruption() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("blocked.example");
    let fingerprint = [3; 32];
    let encoded = encode_engine_cache(&mut parts, fingerprint).unwrap();
    assert!(decode_engine_cache(&encoded, [4; 32]).is_err());
    for end in 0..encoded.len() {
        assert!(decode_engine_cache(&encoded[..end], fingerprint).is_err());
    }
    for index in 0..encoded.len() {
        let mut damaged = encoded.clone();
        damaged[index] ^= 0x5a;
        assert!(decode_engine_cache(&damaged, fingerprint).is_err());
    }
}

#[test]
/// The server reads the cache file as it goes, so that reader must accept and reject exactly what
/// the in-memory one does.
fn engine_cache_file_reader_restores_and_rejects_like_the_slice_decoder() {
    let read = |bytes: &[u8], fingerprint| {
        read_engine_cache(&mut std::io::Cursor::new(bytes), fingerprint)
    };
    let mut parts = EngineParts::default();
    parts.block.add_suffix_src("blocked.example", 0);
    parts.allow.add_exact_src("ok.blocked.example", 1);
    parts.regex_allow.push("^safe\\.".into());
    parts.sources = vec!["block.txt".into(), "allow.txt".into()];
    let fingerprint = [3; 32];
    let encoded = encode_engine_cache(&mut parts, fingerprint).unwrap();
    for name in ["ads.blocked.example", "ok.blocked.example", "safe.example"] {
        assert_eq!(
            verdict(read(&encoded, fingerprint).unwrap(), name, RecordType::A),
            verdict(
                decode_engine_cache(&encoded, fingerprint).unwrap(),
                name,
                RecordType::A
            ),
            "파일로 읽은 캐시의 판정이 메모리에서 읽은 판정과 다릅니다: {name}"
        );
    }
    assert!(read(&encoded, [4; 32]).is_err());
    for end in 0..encoded.len() {
        assert!(read(&encoded[..end], fingerprint).is_err());
    }
    for index in 0..encoded.len() {
        let mut damaged = encoded.clone();
        damaged[index] ^= 0x5a;
        assert!(read(&damaged, fingerprint).is_err());
    }
    let mut longer = encoded.clone();
    longer.push(0);
    assert!(read(&longer, fingerprint).is_err());
}

#[test]
fn engine_cache_rejects_over_limit_content_at_encode_time() {
    let mut parts = EngineParts::default();
    parts.sources = vec!["x".repeat(MAX_STRING_BYTES + 1)];
    assert!(encode_engine_cache(&mut parts, [1; 32]).is_err());

    let mut parts = EngineParts::default();
    parts.regex_block = vec![RegexRule::from(""); MAX_ITEMS + 1];
    assert!(encode_engine_cache(&mut parts, [1; 32]).is_err());

    let mut parts = EngineParts::default();
    parts.sources = vec!["x".repeat(MAX_STRING_BYTES)];
    let encoded = encode_engine_cache(&mut parts, [1; 32]).unwrap();
    assert!(decode_engine_cache(&encoded, [1; 32]).is_ok());
}

#[test]
#[expect(clippy::too_many_lines)]
fn engine_cache_roundtrips_rewrites_clients_rpz_and_report() {
    let mut parts = EngineParts::default();
    parts.rewrites.add_exact(
        "rewrite.example",
        RewriteTarget::ip("192.0.2.1".parse::<std::net::IpAddr>().unwrap()),
    );
    parts.regex_rewrites.push((
        RewriteTarget::cname(Name::from_str("target.example").unwrap()),
        "^alias\\.".into(),
    ));
    parts.client_rules.push(ClientRule {
        domain: "clients.example".into(),
        allow: true,
        clients: vec![ClientCond::Net {
            negated: false,
            net: "127.0.0.0/8".parse().unwrap(),
        }],
        ctags: vec![(false, "trusted".into())],
        denyallow: vec!["deny.clients.example".into()],
        ..ClientRule::default()
    });
    parts.rpz_client_ip.push(RpzIpRule::new(
        "127.0.0.0/8".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::Refused),
        0,
    ));
    parts
        .rpz_nsdname
        .push(RpzNameRule::new("ns.example", true, FilterVerdict::Allow, 0).unwrap());
    parts.report.unsupported_modifier.insert("foo".into(), 2);
    let ip = |text: &str| RewriteTarget::ip(text.parse::<std::net::IpAddr>().unwrap());
    parts.rewrites.add_rule("rule.example", ip("192.0.2.2"));
    parts
        .rewrites
        .add_rule_src("rule.example", ip("192.0.2.3"), 0);
    parts.rewrite_exceptions.push(RewriteException {
        pattern: "rule.example".into(),
        regex: false,
        value: None,
    });
    parts.rewrite_exceptions.push(RewriteException {
        pattern: r"^nx\.".into(),
        regex: true,
        value: Some(RewriteValue::Answer(ip("192.0.2.3"))),
    });
    parts.rewrite_nxdomain.add_suffix("nx.example");
    parts.regex_nxdomain.push(r"^nx[0-9]\.".into());
    let mut txt = DomainSet::default();
    txt.add_suffix("txt.example");
    parts.typed_allow.push((RecordType::TXT, txt));
    let mut not_a = DomainSet::default();
    not_a.add_exact("not-a.example");
    parts.typed_allow_except.push((vec![RecordType::A], not_a));
    let mx = RegexRule {
        pattern: r"^mx\.".into(),
        source: 0,
    };
    parts.regex_typed_allow.push((RecordType::MX, mx));
    parts
        .regex_typed_allow_except
        .push((vec![RecordType::A], r"^na\.".into()));
    for (zone, action) in [
        ("corp.example", LocalZoneAction::Deny),
        ("api.corp.example", LocalZoneAction::Transparent),
        ("lan", LocalZoneAction::Refuse),
        (
            "static.example",
            LocalZoneAction::Rewrite(RewriteTarget::cname(
                Name::from_str("target.example").unwrap(),
            )),
        ),
    ] {
        parts.local_zones.insert(zone, action).unwrap();
    }
    let mut listed = StaticZone::new("hosts.example");
    listed
        .insert(
            "www.hosts.example",
            RewriteTarget::Records(vec![RData::A("192.0.2.7".parse().unwrap())]),
        )
        .unwrap();
    listed
        .insert(
            "mail.dept.hosts.example",
            RewriteTarget::cname(Name::from_str("www.hosts.example").unwrap()),
        )
        .unwrap();
    parts
        .local_zones
        .insert("hosts.example", LocalZoneAction::Static(listed))
        .unwrap();

    let encoded = encode_engine_cache(&mut parts, [9; 32]).unwrap();
    let restored = decode_engine_cache(&encoded, [9; 32]).unwrap();
    assert_eq!(restored.rewrites.len(), 3);
    let rules = |parts: &EngineParts| -> Vec<(RewriteTarget, u32)> {
        let rules = &parts.rewrites.rules["rule.example"];
        rules.iter().map(|r| (r.target.clone(), r.source)).collect()
    };
    assert_eq!(rules(&restored), rules(&parts));
    assert_eq!(restored.rewrite_exceptions, parts.rewrite_exceptions);
    assert_eq!(restored.rewrite_nxdomain.len(), 1);
    assert_eq!(restored.regex_nxdomain, parts.regex_nxdomain);
    assert_eq!(restored.typed_allow.len(), 1);
    assert_eq!(restored.typed_allow_except.len(), 1);
    assert_eq!(restored.regex_typed_allow, parts.regex_typed_allow);
    assert_eq!(
        restored.regex_typed_allow_except,
        parts.regex_typed_allow_except
    );
    assert_eq!(restored.regex_rewrites.len(), 1);
    assert_eq!(restored.client_rules.len(), 1);
    assert_eq!(restored.rpz_client_ip.len(), 1);
    assert_eq!(restored.rpz_nsdname.len(), 1);
    assert_eq!(restored.rpz_nsdname[0].name, parts.rpz_nsdname[0].name);
    assert!(
        restored.rpz_nsdname[0].subdomains,
        "`*.` 소유자 표시가 캐시를 거쳐도 남아야 합니다"
    );
    assert_eq!(restored.report.unsupported_modifier.get("foo"), Some(&2));
    // Static zones are a hash map, so Debug order varies; compare sorted by name.
    let canonical = |set: &LocalZoneSet| {
        let mut out: Vec<_> = set
            .iter()
            .map(|(zone, action)| {
                let text = match action {
                    LocalZoneAction::Static(data) => {
                        let mut names: Vec<_> = data
                            .iter()
                            .map(|(name, target)| format!("{name}={target:?}"))
                            .collect();
                        names.sort();
                        format!("Static{names:?}")
                    }
                    other => format!("{other:?}"),
                };
                (zone.to_string(), text)
            })
            .collect();
        out.sort();
        out
    };
    let zones = canonical(&restored.local_zones);
    assert_eq!(zones, canonical(&parts.local_zones));
    assert_eq!(zones.len(), 5);
    let Some((_, LocalZoneAction::Static(data))) = restored
        .local_zones
        .iter()
        .find(|(zone, _)| *zone == "hosts.example")
    else {
        panic!("static 영역이 복원되지 않았습니다");
    };
    assert!(matches!(
        data.answer("dept.hosts.example"),
        crate::engine::StaticAnswer::NoData
    ));
}

#[test]
/// The header hash would stop a plain mutation before the payload parser, so each mutation is
/// resealed to reach the real parser. The acceptance rate is also checked to be nonzero, so
/// mutations that are too strict cannot silently disarm the test.
#[expect(clippy::too_many_lines)]
fn cache_decoder_never_panics_on_resealed_mutations() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix_src("blocked.example", 0);
    parts.block.add_exact_src("exact.blocked.example", 1);
    parts.allow.add_exact_src("ok.blocked.example", 1);
    parts.regex_block.push("^ad[0-9]+\\.".into());
    parts.regex_allow.push("^safe\\.".into());
    let mut typed = DomainSet::default();
    typed.add_suffix("typed.example");
    parts.typed_block.push((RecordType::AAAA, typed));
    parts.rewrites.add_exact(
        "rewrite.example",
        RewriteTarget::ip("192.0.2.1".parse::<std::net::IpAddr>().unwrap()),
    );
    parts.regex_rewrites.push((
        RewriteTarget::cname(Name::from_str("target.example").unwrap()),
        "^alias\\.".into(),
    ));
    parts.client_rules.push(ClientRule {
        domain: "clients.example".into(),
        allow: true,
        clients: vec![ClientCond::Net {
            negated: false,
            net: "127.0.0.0/8".parse().unwrap(),
        }],
        ctags: vec![(false, "trusted".into())],
        denyallow: vec!["deny.clients.example".into()],
        ..ClientRule::default()
    });
    parts.rpz_client_ip.push(RpzIpRule::new(
        "127.0.0.0/8".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::Refused),
        0,
    ));
    parts
        .rpz_nsdname
        .push(RpzNameRule::new("ns.example", false, FilterVerdict::Allow, 0).unwrap());
    crate::parse_rpz_text(
        "rpz.example CNAME .\n*.rpz.example A 192.0.2.9\nok.rpz.example CNAME rpz-passthru.\n",
        &mut parts,
    );
    parts.sources = vec!["block.txt".into(), "allow.txt".into()];
    parts.report.rules_total = 9;
    parts.report.unsupported_modifier.insert("foo".into(), 2);

    let fingerprint = [0x33; 32];
    let seed = encode_engine_cache(&mut parts, fingerprint).expect("시드 캐시 인코딩");

    let reseal = |body: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_BYTES + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&tag_of(LAYOUT));
        out.extend_from_slice(&fingerprint);
        out.extend_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend_from_slice(&<[u8; 32]>::from(Sha256::digest(body)));
        out.extend_from_slice(body);
        out
    };

    // Never below the default: a few mutations may all be rejected and fail the acceptance check.
    let iters = std::env::var("ONETDNS_SWEEP_ITERS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|value| (value / 200).clamp(200, 20_000))
        .unwrap_or(200);

    let mut state = 0x243F_6A88_85A3_08D3u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut accepted = 0u64;
    for _ in 0..iters {
        let mut body = seed[HEADER_BYTES..].to_vec();

        let index = (next() % body.len() as u64) as usize;
        match next() % 10 {
            0..=4 => body[index] = (next() & 0xff) as u8,
            5..=7 => body[index] ^= 1 << (next() % 8),
            8 => body.insert(index, (next() & 0xff) as u8),
            _ => body.truncate(index),
        }
        let encoded = reseal(&body);
        if let Ok(restored) = decode_engine_cache(&encoded, fingerprint) {
            accepted += 1;
            let engine = crate::BlockEngine::new(restored, BlockResponse::NxDomain);
            for name in [
                "blocked.example",
                "deep.sub.blocked.example",
                "ok.blocked.example",
                "ad12.example",
                "typed.example",
                "rewrite.example",
                "alias.example",
                "clients.example",
                "rpz.example",
                "a.rpz.example",
                "ok.rpz.example",
            ] {
                let Ok(name) = Name::from_str(name) else {
                    continue;
                };
                let _ = engine.verdict(&name, RecordType::A, &client());
                let _ = engine.verdict(&name, RecordType::AAAA, &client());
            }
        }

        let mut header_damaged = seed.clone();
        let index = (next() % HEADER_BYTES as u64) as usize;
        header_damaged[index] ^= 1 << (next() % 8);
        assert!(decode_engine_cache(&header_damaged, fingerprint).is_err());
    }

    assert!(
        accepted > 0,
        "재봉인한 변형 {iters}건 중 {accepted}건 복원: 본문 파서 노출 확인"
    );
}
