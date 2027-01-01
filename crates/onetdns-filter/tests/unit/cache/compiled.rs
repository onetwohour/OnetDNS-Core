use super::*;
use onetdns_core::fuzz::Rng;
use onetdns_core::{BlockResponse, CnameTarget, FilterVerdict, RewriteTarget};
use onetdns_proto::{Name, RData};
use sha2::{Digest, Sha256};

use crate::cache::seal::tag_of;
use crate::engine::testing::{client, typed_names};
use crate::engine::{
    ClientAction, ClientCond, ClientRule, LocalZoneAction, LocalZoneSet, RegexAction, RegexRule,
    RewriteValue, RpzIpRule, StaticZone, TypeSet,
};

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

fn read_back(parts: &EngineParts) -> EngineParts {
    read(&written(parts, [9; 32]), [9; 32]).unwrap()
}

fn ip(text: &str) -> RewriteTarget {
    RewriteTarget::ip(text.parse::<std::net::IpAddr>().unwrap())
}

fn alias(name: &str) -> RewriteTarget {
    RewriteTarget::cname(Name::from_str(name).unwrap())
}

fn loopback_rule() -> ClientRule {
    ClientRule {
        domain: "clients.example".into(),
        clients: vec![ClientCond::Net {
            negated: false,
            net: "127.0.0.0/8".parse().unwrap(),
        }],
        ctags: vec![(false, "trusted".into())],
        denyallow: vec!["deny.clients.example".into()],
        ..ClientRule::default()
    }
}

fn loopback_refused() -> RpzIpRule {
    let refused = FilterVerdict::Block(BlockResponse::Refused);
    RpzIpRule::new("127.0.0.0/8".parse().unwrap(), refused, 0)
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
fn rewrites_read_back_with_their_sources_and_exceptions() {
    let mut parts = EngineParts::default();
    let rewrites = &mut parts.rewrites;
    rewrites.add_exact("rewrite.example", ip("192.0.2.1"));
    rewrites.add_suffix("under.example", ip("2001:db8::1"));
    rewrites.add_rule("rule.example", ip("192.0.2.2"));
    rewrites.add_rule_src("rule.example", ip("192.0.2.3"), 0);
    let lifted = [None, Some(RewriteValue::Answer(ip("192.0.2.3")))];
    parts.rewrite_exceptions = lifted
        .map(|value| RewriteException {
            domain: "rule.example".into(),
            value,
        })
        .into();
    parts.rewrite_nxdomain.add_suffix("nx.example");

    let restored = read_back(&parts);
    assert_eq!(
        format!("{:?}", restored.rewrites),
        format!("{:?}", parts.rewrites)
    );
    assert_eq!(restored.rewrite_exceptions, parts.rewrite_exceptions);
    let refused = restored.rewrite_nxdomain.entries();
    assert_eq!(refused, parts.rewrite_nxdomain.entries());
    assert_eq!(refused.len(), 1);
}

#[test]
fn every_regex_action_and_type_condition_reads_back() {
    let txt = || TypeSet::only(vec![RecordType::TXT]);
    let not_a = || TypeSet::except(vec![RecordType::A]);
    let answer = || RewriteValue::Answer(alias("target.example"));
    let actions = [
        RegexAction::Block,
        RegexAction::BlockImportant,
        RegexAction::BlockTyped(TypeSet::only(vec![RecordType::MX, RecordType::TXT])),
        RegexAction::Allow,
        RegexAction::AllowImportant,
        RegexAction::AllowTyped(not_a()),
        RegexAction::Rewrite(answer()),
        RegexAction::Rewrite(RewriteValue::NxDomain),
        RegexAction::LiftRewrite(None),
        RegexAction::LiftRewrite(Some(answer())),
    ];
    let rule = |(source, action)| RegexRule {
        source,
        ..RegexRule::new(r"^alias\.", action)
    };
    let parts = EngineParts {
        regexes: (0..).zip(actions).map(rule).collect(),
        typed_allow: typed_names([(txt(), "txt.example", 0), (not_a(), "not-a.example", 1)]),
        ..EngineParts::default()
    };

    let restored = read_back(&parts);
    assert_eq!(restored.regexes, parts.regexes);
    assert_eq!(restored.typed_allow.entries(), parts.typed_allow.entries());
    assert_eq!(restored.typed_allow.entries().len(), 2);
}

#[test]
fn client_rules_rpz_addresses_and_the_report_read_back() {
    let mut parts = EngineParts {
        client_rules: vec![ClientRule {
            types: Some(TypeSet::except(vec![RecordType::TXT])),
            ..loopback_rule()
        }],
        rpz_client_ip: vec![loopback_refused()],
        ..EngineParts::default()
    };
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
    parts.report.unsupported_modifier.insert("foo".into(), 2);

    let restored = read_back(&parts);
    assert_eq!(restored.client_rules, parts.client_rules);
    let shown = |parts: &EngineParts| format!("{:?} {:?}", parts.rpz_client_ip, parts.report);
    assert_eq!(shown(&restored), shown(&parts));
}

#[test]
fn local_zones_read_back_with_the_names_they_list() {
    let mut listed = StaticZone::new("hosts.example");
    for (name, target) in [
        (
            "www.hosts.example",
            RewriteTarget::Records(vec![RData::A("192.0.2.7".parse().unwrap())]),
        ),
        ("mail.dept.hosts.example", alias("www.hosts.example")),
    ] {
        listed.insert(name, target).unwrap();
    }
    let mut parts = EngineParts::default();
    let rewrite = LocalZoneAction::Rewrite(alias("target.example"));
    for (zone, action) in [
        ("corp.example", LocalZoneAction::Deny),
        ("api.corp.example", LocalZoneAction::Transparent),
        ("lan", LocalZoneAction::Refuse),
        ("static.example", rewrite),
        ("hosts.example", LocalZoneAction::Static(listed)),
    ] {
        parts.local_zones.insert(zone, action).unwrap();
    }

    let restored = read_back(&parts);
    // Static zones are a hash map, so Debug order varies.
    let shown = |set: &LocalZoneSet| {
        let zones = set.iter().map(|(zone, action)| match action {
            LocalZoneAction::Static(data) => {
                let names = data
                    .iter()
                    .map(|(name, target)| format!("{name}={target:?}"));
                let mut names: Vec<_> = names.collect();
                names.sort();
                format!("{zone} Static{names:?}")
            }
            other => format!("{zone} {other:?}"),
        });
        let mut zones: Vec<_> = zones.collect();
        zones.sort();
        zones
    };
    assert_eq!(shown(&restored.local_zones), shown(&parts.local_zones));
    assert_eq!(restored.local_zones.iter().count(), 5);
    let mut zones = restored.local_zones.iter();
    let (_, hosts) = zones.find(|(zone, _)| *zone == "hosts.example").unwrap();
    let LocalZoneAction::Static(data) = hosts else {
        panic!("static 영역이 복원되지 않았습니다: {hosts:?}");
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

fn a_rule_of_every_kind() -> EngineParts {
    let mut parts = EngineParts {
        regexes: vec![
            RegexRule::new("^ad[0-9]+\\.", RegexAction::Block),
            RegexRule::new("^safe\\.", RegexAction::Allow),
            RegexRule::new(
                "^alias\\.",
                RegexAction::Rewrite(RewriteValue::Answer(alias("target.example"))),
            ),
        ],
        typed_block: typed_names([
            (TypeSet::only(vec![RecordType::AAAA]), "typed.example", 0),
            (TypeSet::except(vec![RecordType::A]), "typed.example", 1),
        ]),
        client_rules: vec![ClientRule {
            action: ClientAction::Allow,
            ..loopback_rule()
        }],
        rpz_client_ip: vec![loopback_refused()],
        sources: vec!["block.txt".into(), "allow.txt".into()],
        ..EngineParts::default()
    };
    parts.block.add_suffix_src("blocked.example", 0);
    parts.block.add_exact_src("exact.blocked.example", 1);
    parts.allow.add_exact_src("ok.blocked.example", 1);
    parts.rewrites.add_exact("rewrite.example", ip("192.0.2.1"));
    crate::parse_rpz_text(
        "rpz.example CNAME .
*.rpz.example A 192.0.2.9
ok.rpz.example CNAME rpz-passthru.
ns.example.rpz-nsdname CNAME rpz-passthru.
",
        &mut parts,
    );
    parts.report.rules_total = 9;
    parts.report.unsupported_modifier.insert("foo".into(), 2);
    parts
}

fn ask_every_rule(parts: EngineParts) {
    let engine = crate::BlockEngine::new(parts, BlockResponse::NxDomain);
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
        let name = Name::from_str(name).unwrap();
        for rtype in [RecordType::A, RecordType::AAAA] {
            let _ = engine.verdict(&name, rtype, &client());
        }
    }
}

/// One change a time: with several, few bodies would still be read.
fn changed(rng: &mut Rng, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    let index = rng.below(body.len());
    match rng.below(10) {
        0..=4 => body[index] = rng.byte(),
        5..=7 => body[index] ^= 1 << rng.below(8),
        8 => body.insert(index, rng.byte()),
        _ => body.truncate(index),
    }
    body
}

#[test]
fn cache_decoder_never_panics_on_resealed_mutations() {
    let fingerprint = [0x33; 32];
    let seed = written(&a_rule_of_every_kind(), fingerprint);

    // Never below the default: a few mutations may all be rejected.
    let iters = std::env::var("ONETDNS_SWEEP_ITERS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map_or(200, |value| (value / 200).clamp(200, 20_000));
    let mut rng = Rng::new(0x243F_6A88_85A3_08D3);
    let mut accepted = 0;
    for _ in 0..iters {
        let body = changed(&mut rng, &seed[HEADER_BYTES..]);
        if let Ok(restored) = read(&reseal(&body, fingerprint), fingerprint) {
            accepted += 1;
            ask_every_rule(restored);
        }

        let mut header_damaged = seed.clone();
        header_damaged[rng.below(HEADER_BYTES)] ^= 1 << rng.below(8);
        assert!(read(&header_damaged, fingerprint).is_err());
    }
    assert!(
        accepted > 0,
        "재봉인한 변형 {iters}건 중 하나도 본문 파서를 통과하지 못했습니다"
    );
}
