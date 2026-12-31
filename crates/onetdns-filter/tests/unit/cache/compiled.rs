use super::*;
use onetdns_core::{
    BlockResponse, ClientInfo, CnameTarget, FilterVerdict, RewriteTarget, Transport,
};
use onetdns_proto::{Name, RData};
use sha2::{Digest, Sha256};

use crate::cache::seal::tag_of;
use crate::engine::testing::typed_names;
use crate::engine::{
    ClientAction, ClientCond, ClientRule, LocalZoneAction, LocalZoneSet, RegexAction, RegexRule,
    RewriteValue, RpzIpRule, StaticZone, TypeSet,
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

fn written(parts: &EngineParts, fingerprint: [u8; 32]) -> Vec<u8> {
    let mut file = std::io::Cursor::new(Vec::new());
    write_engine_cache(parts, fingerprint, &mut file).unwrap();
    file.into_inner()
}

fn read(encoded: &[u8], fingerprint: [u8; 32]) -> Result<EngineParts, CacheError> {
    read_engine_cache(&mut std::io::Cursor::new(encoded), fingerprint)
}

#[test]
fn engine_cache_roundtrip_preserves_domain_and_typed_verdicts() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix_src("blocked.example", 0);
    parts.allow.add_exact_src("ok.blocked.example", 1);
    let aaaa = TypeSet::only(vec![RecordType::AAAA]);
    parts.typed_block = typed_names([(aaaa, "typed.example", 0)]);
    let safe = RegexRule::new("^safe\\.", RegexAction::Allow);
    parts.regexes.push(safe);
    parts.sources = vec!["block.txt".into(), "allow.txt".into()];
    parts.report.rules_total = 3;

    let fingerprint = [7; 32];
    let encoded = written(&parts, fingerprint);
    assert_eq!(&encoded[8..12], &tag_of(LAYOUT));
    let restored = read(&encoded, fingerprint).unwrap();
    assert_eq!(
        verdict(restored, "typed.example", RecordType::AAAA),
        "Block(NxDomain)"
    );

    let restored = read(&encoded, fingerprint).unwrap();
    assert_eq!(
        verdict(restored, "ok.blocked.example", RecordType::A),
        "Allow"
    );
}

#[test]
fn engine_cache_roundtrip_keeps_noresponse_rules() {
    let mut parts = EngineParts::default();
    parts.no_response.add_suffix_src("quiet.example", 0);
    let drop = RegexAction::Rewrite(RewriteValue::NoResponse);
    parts.regexes = vec![RegexRule::new("^scan[0-9]+\\.", drop)];
    parts.rpz_ip.push(RpzIpRule::new(
        "192.0.2.0/24".parse().unwrap(),
        FilterVerdict::Drop,
        0,
    ));
    parts.sources = vec!["quiet.txt".into()];

    let encoded = written(&parts, [4; 32]);
    let restored = read(&encoded, [4; 32]).unwrap();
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
    assert_eq!(quiet.source, Some("quiet.txt"));
    assert!(matches!(ask("scan9.example").verdict, FilterVerdict::Drop));
    assert!(
        matches!(ask("other.example").verdict, FilterVerdict::Allow),
        "대조군이 무효입니다: 규칙에 없는 이름이 막혔습니다"
    );
}

#[test]
fn engine_cache_roundtrip_keeps_rpz_zones() {
    let mut zones = crate::loader::RpzZones::default();
    zones.read_text("8.0.0.0.10.rpz-ip CNAME .\n*.ns.example.rpz-nsdname CNAME .\n");
    zones.read_text("32.7.0.0.10.rpz-ip CNAME rpz-passthru.\nb.example.rpz-nsdname CNAME *.\n");
    let mut parts = EngineParts::default();
    zones.build(&mut parts, usize::MAX).unwrap();
    let encoded = written(&parts, [5; 32]);
    let restored = read(&encoded, [5; 32]).unwrap();
    let ip_zones: Vec<u32> = restored.rpz_ip.iter().map(|rule| rule.zone).collect();
    assert_eq!(ip_zones, [0, 1]);
    assert_eq!(
        restored.rpz_nsdnames.actions(),
        parts.rpz_nsdnames.actions()
    );
    assert_eq!(restored.rpz_nsdnames.len(), 2);
    let engine = crate::BlockEngine::new(restored, BlockResponse::NxDomain);
    let ns = [Name::from_str("a.ns.example.").unwrap()];
    assert!(matches!(
        engine.rpz_ns_verdict(&Name::from_str("www.example.").unwrap(), &ns, [], []),
        Some(FilterVerdict::Block(BlockResponse::NxDomain))
    ));
}

#[test]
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
    let encoded = written(&parts, [5; 32]);
    let restored = read(&encoded, [5; 32]).unwrap();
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
fn encoded_header_fields_sit_at_pinned_offsets() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("blocked.example");
    let fingerprint = [0x5a; 32];
    let encoded = written(&parts, fingerprint);

    assert_eq!(&encoded[..8], MAGIC.as_slice());
    assert_eq!(&encoded[8..12], &tag_of(LAYOUT));
    assert_eq!(&encoded[12..44], &fingerprint);
    let payload_len = u64::from_le_bytes(encoded[44..52].try_into().unwrap()) as usize;
    assert_eq!(payload_len, encoded.len() - HEADER_BYTES);
    let digest: [u8; 32] = Sha256::digest(&encoded[HEADER_BYTES..]).into();
    assert_eq!(&encoded[52..HEADER_BYTES], &digest);
}

#[test]
fn cache_written_with_another_layout_is_rejected() {
    let fingerprint = [0x5a; 32];
    let encoded = written(&EngineParts::default(), fingerprint);
    let mut tampered = encoded.clone();
    tampered[8] ^= 0xff;
    assert!(
        read(&tampered, fingerprint).is_err(),
        "다른 배치로 적힌 캐시를 받아들였습니다"
    );
    assert!(read(&encoded, fingerprint).is_ok());
}

#[test]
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
        write_engine_cache(&parts, [7; 32], &mut output),
        Err(CacheWriteError::Io(_))
    ));
}

#[test]
fn engine_cache_rejects_wrong_input_truncation_and_every_single_byte_corruption() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("blocked.example");
    let fingerprint = [3; 32];
    let encoded = written(&parts, fingerprint);
    assert!(read(&encoded, [4; 32]).is_err());
    for end in 0..encoded.len() {
        assert!(read(&encoded[..end], fingerprint).is_err());
    }
    for index in 0..encoded.len() {
        let mut damaged = encoded.clone();
        damaged[index] ^= 0x5a;
        assert!(read(&damaged, fingerprint).is_err());
    }
    let longer = [&encoded[..], &[0]].concat();
    assert!(read(&longer, fingerprint).is_err());
}

#[test]
#[expect(clippy::too_many_lines)]
fn engine_cache_roundtrips_rewrites_clients_rpz_and_report() {
    let mut parts = EngineParts::default();
    parts.rewrites.add_exact(
        "rewrite.example",
        RewriteTarget::ip("192.0.2.1".parse::<std::net::IpAddr>().unwrap()),
    );
    parts.client_rules.push(ClientRule {
        domain: "clients.example".into(),
        types: Some(TypeSet::except(vec![RecordType::TXT])),
        clients: vec![ClientCond::Net {
            negated: false,
            net: "127.0.0.0/8".parse().unwrap(),
        }],
        ctags: vec![(false, "trusted".into())],
        denyallow: vec!["deny.clients.example".into()],
        ..ClientRule::default()
    });
    for action in [
        ClientAction::Allow,
        ClientAction::Rewrite(RewriteValue::Refused),
    ] {
        let clients = vec![ClientCond::Id {
            negated: true,
            id: "tv".into(),
        }];
        parts.client_rules.push(ClientRule {
            action,
            clients,
            ..ClientRule::default()
        });
    }
    parts.rpz_client_ip.push(RpzIpRule::new(
        "127.0.0.0/8".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::Refused),
        0,
    ));
    parts.report.unsupported_modifier.insert("foo".into(), 2);
    let ip = |text: &str| RewriteTarget::ip(text.parse::<std::net::IpAddr>().unwrap());
    parts.rewrites.add_rule("rule.example", ip("192.0.2.2"));
    parts
        .rewrites
        .add_rule_src("rule.example", ip("192.0.2.3"), 0);
    for value in [None, Some(RewriteValue::Answer(ip("192.0.2.3")))] {
        parts.rewrite_exceptions.push(RewriteException {
            domain: "rule.example".into(),
            value,
        });
    }
    parts.rewrite_nxdomain.add_suffix("nx.example");
    let alias = RewriteTarget::cname(Name::from_str("target.example").unwrap());
    for action in [
        RegexAction::Block,
        RegexAction::BlockImportant,
        RegexAction::BlockTyped(TypeSet::only(vec![RecordType::MX, RecordType::TXT])),
        RegexAction::Allow,
        RegexAction::AllowImportant,
        RegexAction::AllowTyped(TypeSet::except(vec![RecordType::A])),
        RegexAction::Rewrite(RewriteValue::Answer(alias.clone())),
        RegexAction::Rewrite(RewriteValue::NxDomain),
        RegexAction::LiftRewrite(None),
        RegexAction::LiftRewrite(Some(RewriteValue::Answer(alias))),
    ] {
        let source = parts.regexes.len() as u32;
        parts.regexes.push(RegexRule {
            source,
            ..RegexRule::new(r"^alias\.", action)
        });
    }
    parts.typed_allow = typed_names([
        (TypeSet::only(vec![RecordType::TXT]), "txt.example", 0),
        (TypeSet::except(vec![RecordType::A]), "not-a.example", 1),
    ]);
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

    let encoded = written(&parts, [9; 32]);
    let restored = read(&encoded, [9; 32]).unwrap();
    assert_eq!(restored.rewrites.len(), 3);
    let rules = |parts: &EngineParts| -> Vec<(RewriteTarget, u32)> {
        let rules = &parts.rewrites.rules["rule.example"];
        rules.iter().map(|r| (r.target.clone(), r.source)).collect()
    };
    assert_eq!(rules(&restored), rules(&parts));
    assert_eq!(restored.rewrite_exceptions, parts.rewrite_exceptions);
    assert_eq!(restored.rewrite_nxdomain.len(), 1);
    assert_eq!(restored.typed_allow.entries(), parts.typed_allow.entries());
    assert_eq!(restored.typed_allow.entries().len(), 2);
    assert_eq!(restored.regexes, parts.regexes);
    assert_eq!(restored.client_rules, parts.client_rules);
    assert_eq!(restored.rpz_client_ip.len(), 1);
    assert_eq!(restored.report.unsupported_modifier.get("foo"), Some(&2));
    // Static zones are a hash map, so Debug order varies.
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

fn reseal(body: &[u8], fingerprint: [u8; 32]) -> Vec<u8> {
    let digest = Sha256::digest(body).into();
    let header = seal(MAGIC, LAYOUT, fingerprint, body.len(), digest);
    [&header, body].concat()
}

#[test]
fn a_sealed_name_with_record_types_out_of_order_is_rejected() {
    let (a, mx) = (RecordType::A, RecordType::MX);
    for (types, whole) in [([a, mx], true), ([mx, a], false), ([a, a], false)] {
        let sources = TypeSources {
            listed: types.map(|rtype| (rtype, Some(0))).into(),
            others: None,
        };
        let names = NameMap::of([("x.test", 0)]);
        let parts = EngineParts {
            typed_block: TypedNames::new(names, [sources].into()).unwrap(),
            ..EngineParts::default()
        };
        assert_eq!(
            read(&written(&parts, [1; 32]), [1; 32]).is_ok(),
            whole,
            "{types:?}"
        );
    }
}

#[test]
fn a_sealed_cache_with_bytes_left_over_is_rejected() {
    let written = written(&EngineParts::default(), [1; 32]);
    let body = &written[HEADER_BYTES..];
    assert!(read(&reseal(body, [1; 32]), [1; 32]).is_ok());
    let longer = [body, &[0]].concat();
    assert!(read(&reseal(&longer, [1; 32]), [1; 32]).is_err());
}

#[test]
#[expect(clippy::too_many_lines)]
fn cache_decoder_never_panics_on_resealed_mutations() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix_src("blocked.example", 0);
    parts.block.add_exact_src("exact.blocked.example", 1);
    parts.allow.add_exact_src("ok.blocked.example", 1);
    let alias = RewriteTarget::cname(Name::from_str("target.example").unwrap());
    parts.regexes = vec![
        RegexRule::new("^ad[0-9]+\\.", RegexAction::Block),
        RegexRule::new("^safe\\.", RegexAction::Allow),
        RegexRule::new(
            "^alias\\.",
            RegexAction::Rewrite(RewriteValue::Answer(alias)),
        ),
    ];
    parts.typed_block = typed_names([
        (TypeSet::only(vec![RecordType::AAAA]), "typed.example", 0),
        (TypeSet::except(vec![RecordType::A]), "typed.example", 1),
    ]);
    parts.rewrites.add_exact(
        "rewrite.example",
        RewriteTarget::ip("192.0.2.1".parse::<std::net::IpAddr>().unwrap()),
    );
    parts.client_rules.push(ClientRule {
        domain: "clients.example".into(),
        action: ClientAction::Allow,
        clients: vec![ClientCond::Net {
            negated: false,
            net: "127.0.0.0/8".parse().unwrap(),
        }],
        ctags: vec![(false, "trusted".into())],
        denyallow: vec!["deny.clients.example".into()],
        ..ClientRule::default()
    });
    crate::parse_rpz_text(
        "rpz.example CNAME .
*.rpz.example A 192.0.2.9
ok.rpz.example CNAME rpz-passthru.
ns.example.rpz-nsdname CNAME rpz-passthru.
",
        &mut parts,
    );
    parts.rpz_client_ip.push(RpzIpRule::new(
        "127.0.0.0/8".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::Refused),
        0,
    ));
    parts.sources = vec!["block.txt".into(), "allow.txt".into()];
    parts.report.rules_total = 9;
    parts.report.unsupported_modifier.insert("foo".into(), 2);

    let fingerprint = [0x33; 32];
    let seed = written(&parts, fingerprint);

    // Never below the default: a few mutations may all be rejected.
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
        let encoded = reseal(&body, fingerprint);
        if let Ok(restored) = read(&encoded, fingerprint) {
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
        assert!(read(&header_damaged, fingerprint).is_err());
    }

    assert!(
        accepted > 0,
        "재봉인한 변형 {iters}건 중 {accepted}건 복원: 본문 파서 노출 확인"
    );
}
