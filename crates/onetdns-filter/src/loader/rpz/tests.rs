use onetdns_proto::RData;

use super::*;
use crate::engine::BlockEngine;
use crate::loader::testing::verdict;

fn blocked(engine: &BlockEngine, asked: &str) -> bool {
    matches!(verdict(engine, asked), FilterVerdict::Block(_))
}

#[test]
/// A zone transfer writes every owner as an absolute name ending in the zone's name, and repeats
/// the SOA at the end. Reading the full owner as the trigger would miss every query.
fn a_zone_transfer_dump_is_read_below_its_soa_owner() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "; <<>> DiG <<>> axfr rpz.example
rpz.example.\t3600\tIN\tSOA\tns.rpz.example. admin.rpz.example. 1 3600 600 86400 60
rpz.example.\t3600\tIN\tNS\tns.rpz.example.
Bad.Example.RPZ.example. 300 IN CNAME .
*.wild.example.rpz.example. IN 300 CNAME .
32.1.2.0.192.rpz-ip.rpz.example. 300 IN CNAME .
ns.evil.example.rpz-nsdname.rpz.example. 300 IN CNAME .
outside.example. 300 IN CNAME .
rpz.example.\t3600\tIN\tSOA\tns.rpz.example. admin.rpz.example. 1 3600 600 86400 60
",
        &mut parts,
    );
    assert_eq!(parts.rpz_ip.len(), 1, "rpz-ip 트리거 1건");
    assert!(parts.rpz_ip[0].net.contains(&"192.0.2.1".parse().unwrap()));
    assert_eq!(parts.rpz_nsdname.len(), 1, "rpz-nsdname 트리거 1건");
    assert_eq!(parts.rpz_nsdname[0].name.to_string(), "ns.evil.example.");
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    for (asked, expected) in [
        ("bad.example.", true),
        ("a.wild.example.", true),
        ("bad.example.rpz.example.", false),
        ("outside.example.", false),
        ("rpz.example.", false),
    ] {
        assert_eq!(blocked(&eng, asked), expected, "{asked}");
    }
}

#[test]
/// Relative names hang off the current `$ORIGIN`, `@` is the origin, and a line that leaves out
/// its owner adds a record to the owner above it.
fn origins_and_omitted_owners_follow_the_master_file() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "$TTL 300
$ORIGIN RPZ.Example.
@ IN SOA ns admin (
        1 ; serial
        3600 600 86400 60 )
  IN NS ns
bad.example CNAME .
$ORIGIN corp.example
host A 192.0.2.7
     AAAA 2001:db8::7
@ CNAME rpz-passthru.
",
        &mut parts,
    );
    assert_eq!(parts.rpz_qnames.len(), 3, "bad, host, corp 트리거 3건");
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(blocked(&eng, "bad.example."));
    assert_eq!(
        format!("{:?}", verdict(&eng, "host.corp.example.")),
        format!(
            "{:?}",
            FilterVerdict::Rewrite(RewriteTarget::Records(vec![
                RData::A("192.0.2.7".parse().unwrap()),
                RData::Aaaa("2001:db8::7".parse().unwrap()),
            ]))
        ),
        "소유자를 생략한 줄의 레코드도 같은 답에 들어가야 합니다"
    );
    assert!(matches!(
        verdict(&eng, "corp.example."),
        FilterVerdict::Allow
    ));
}

#[test]
/// A zone may hold a trigger for a top-level domain; `*.zip` covers the whole TLD.
fn a_top_level_domain_is_a_trigger() {
    let mut parts = EngineParts::default();
    parse_rpz_text("zip CNAME .\n*.mov CNAME .\n", &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    for (asked, expected) in [
        ("zip.", true),
        ("a.zip.", false),
        ("a.mov.", true),
        ("b.a.mov.", true),
        ("mov.", false),
        ("zipper.", false),
    ] {
        assert_eq!(blocked(&eng, asked), expected, "{asked}");
    }
}

#[test]
/// RPZ marks a trigger's kind with the label right below the apex. A name that holds a mark
/// further down is an ordinary name.
fn only_the_label_below_the_apex_marks_a_kind() {
    let mut parts = EngineParts::default();
    parse_rpz_text("x.rpz-ip.example CNAME .\n", &mut parts);
    assert!(
        parts.rpz_ip.is_empty(),
        "표시 레이블이 중간에 있으면 주소 트리거가 아닙니다"
    );
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(blocked(&eng, "x.rpz-ip.example."));
}

#[test]
/// An owner of empty labels would normalize to the root name and block the root queries a
/// resolver primes with.
fn malformed_names_are_not_triggers() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        ".. CNAME .\na..example CNAME .\nbad!.example CNAME .\n*.*.x.example CNAME .\n",
        &mut parts,
    );
    let triggers = parts.rpz_qnames.len();
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(!blocked(&eng, "."), "루트 질의를 막으면 안 됩니다");
    assert_eq!(triggers, 0, "잘못된 이름은 트리거가 아닙니다");
}

#[test]
/// A zone without an SOA is the origin's. A CNAME target without the final dot is relative to the
/// origin, as in any zone, and the special targets are known with or without it. A target that
/// starts with `*.` stands for the query name followed by the rest.
fn cname_targets_follow_the_origin() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "$ORIGIN RPZ.Example.
walled CNAME garden
far CNAME garden.example.
pass CNAME rpz-passthru
wild CNAME *.garden
far-wild CNAME *.Garden.Example.
",
        &mut parts,
    );
    assert_eq!(parts.rpz_qnames.len(), 5);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    let alias = |asked: &str| match verdict(&eng, asked) {
        FilterVerdict::Rewrite(RewriteTarget::Cname(target)) => Some(target),
        _ => None,
    };
    let name = |text: &str| Name::from_str(text).unwrap();
    for (asked, expected) in [
        ("walled.", CnameTarget::Name(name("garden.rpz.example"))),
        ("far.", CnameTarget::Name(name("garden.example"))),
        ("wild.", CnameTarget::Wildcard(name("garden.rpz.example"))),
        ("far-wild.", CnameTarget::Wildcard(name("Garden.Example"))),
    ] {
        assert_eq!(alias(asked), Some(expected), "{asked}");
    }
    assert!(matches!(verdict(&eng, "pass."), FilterVerdict::Allow));
}

#[test]
/// The root and `*.` over it are the NXDOMAIN and NODATA targets however the zone writes them. `*.`
/// as a wildcard target would point every name at itself.
fn special_targets_are_known_after_the_origin_is_applied() {
    let mut parts = EngineParts::default();
    parse_rpz_text("nx.test CNAME @\nnd.test CNAME *\n", &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(matches!(
        verdict(&eng, "nx.test."),
        FilterVerdict::Block(BlockResponse::NxDomain)
    ));
    assert!(matches!(
        verdict(&eng, "nd.test."),
        FilterVerdict::Block(BlockResponse::NoData)
    ));
}

#[test]
/// The `*` owner right below the apex covers every name but the root. Allow-list zones block all
/// names with it and open a few with `rpz-passthru.`.
fn the_apex_wildcard_covers_every_name_but_the_root() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "$ORIGIN rpz.example.
@ SOA ns admin 1 3600 600 86400 60
* CNAME .
ok.test CNAME rpz-passthru.
*.open.test CNAME rpz-passthru.
",
        &mut parts,
    );
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    for (asked, expected) in [
        ("com.", true),
        ("bad.test.", true),
        ("ok.test.", false),
        ("www.ok.test.", true),
        ("www.open.test.", false),
        ("open.test.", true),
        (".", false),
    ] {
        assert_eq!(blocked(&eng, asked), expected, "{asked}");
    }

    let mut alone = EngineParts::default();
    parse_rpz_text("* CNAME .\n", &mut alone);
    assert!(
        blocked(&BlockEngine::new(alone, BlockResponse::NxDomain), "x.test."),
        "`*` 트리거 하나뿐인 영역도 모든 이름을 막아야 합니다"
    );
}

#[test]
fn the_apex_wildcard_nsdname_covers_every_nameserver_but_the_root() {
    let mut parts = EngineParts::default();
    parse_rpz_text("*.rpz-nsdname CNAME .\n", &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    let asked = Name::from_str("www.example").unwrap();
    let listed = |ns: &str| {
        eng.rpz_ns_verdict(&asked, &[Name::from_str(ns).unwrap()], &[], [])
            .is_some()
    };
    assert!(listed("ns.example"));
    assert!(listed("com"));
    assert!(!listed("."), "루트 이름에는 맞지 않아야 합니다");
}

#[test]
fn rpz_ip_decoder_v4_and_v6() {
    let n = rpz_ip_to_net("32.3.2.1.10").unwrap();
    assert!(n.contains(&"10.1.2.3".parse().unwrap()));
    assert!(!n.contains(&"10.1.2.4".parse().unwrap()));

    let n = rpz_ip_to_net("24.0.0.0.10").unwrap();
    assert!(n.contains(&"10.0.0.5".parse().unwrap()));
    assert!(!n.contains(&"10.0.1.5".parse().unwrap()));

    let n = rpz_ip_to_net("128.1.zz.db8.2001").unwrap();
    assert!(n.contains(&"2001:db8::1".parse().unwrap()));
    assert!(!n.contains(&"2001:db8::2".parse().unwrap()));

    assert!(rpz_ip_to_net("33.3.2.1.10").is_none());
    assert!(rpz_ip_to_net("64").is_none());
    assert!(rpz_ip_to_net("128.zz.1.zz.2001").is_none());

    let net = |text: &str| Some(text.parse::<IpNet>().unwrap());
    for (encoded, expected) in [
        ("24.9.2.0.192", net("192.0.2.0/24")),
        ("128.8.7.6.5.4.3.2.1", net("1:2:3:4:5:6:7:8/128")),
        ("48.zz.1.2", net("2:1::/48")),
        ("128.1.2.zz", net("::2:1/128")),
        ("0.zz", net("::/0")),
        ("128.1.2.3.4.5.6.7.8.zz", None),
        ("128.zz.1.2.3.4.5.zz.6", None),
        ("128.1.2.3.4.5.6.7.8.9", None),
        ("128.1.2.3.4.5.6.7", None),
        ("32.256.2.1.10", None),
        ("32.+3.2.1.10", None),
    ] {
        assert_eq!(rpz_ip_to_net(encoded), expected, "{encoded}");
    }
}

#[test]
fn rpz_ip_triggers_parsed() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "32.3.2.1.10.rpz-ip CNAME .\n\
             24.0.0.0.192.rpz-client-ip CNAME rpz-passthru.\n\
             32.1.0.0.127.rpz-nsip CNAME .\n\
             ns.evil.example.rpz-nsdname CNAME .\n\
             *.wild.example.rpz-nsdname CNAME .\n",
        &mut parts,
    );
    assert_eq!(parts.rpz_ip.len(), 1, "rpz-ip 트리거 1건");
    assert_eq!(parts.rpz_client_ip.len(), 1, "rpz-client-ip 트리거 1건");

    assert_eq!(parts.rpz_nsip.len(), 1, "rpz-nsip 트리거 1건");
    assert!(parts.rpz_nsip[0]
        .net
        .contains(&"127.0.0.1".parse().unwrap()));
    assert_eq!(parts.rpz_nsdname.len(), 2, "rpz-nsdname 트리거 2건");
    assert!(
        parts.rpz_qnames.is_empty(),
        "NS 트리거가 qname 트리거로 새지 않음"
    );
    assert!(parts.rpz_ip[0].net.contains(&"10.1.2.3".parse().unwrap()));
    assert!(matches!(parts.rpz_ip[0].verdict, FilterVerdict::Block(_)));
    assert!(parts.rpz_client_ip[0]
        .net
        .contains(&"192.0.0.5".parse().unwrap()));
    assert!(matches!(
        parts.rpz_client_ip[0].verdict,
        FilterVerdict::Allow
    ));

    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    let asked = Name::from_str("www.example").unwrap();
    let listed = |ns: &str| {
        eng.rpz_ns_verdict(&asked, &[Name::from_str(ns).unwrap()], &[], [])
            .is_some()
    };
    assert!(
        listed("ns.evil.example"),
        "소유자 이름과 같은 NS 이름은 맞아야 합니다"
    );
    assert!(
        !listed("a.ns.evil.example"),
        "`*.` 없는 소유자 이름은 그 아래 NS 이름에 맞지 않아야 합니다"
    );
    assert!(!listed("evil.example"), "상위 이름은 맞지 않아야 합니다");
    assert!(
        listed("a.wild.example"),
        "`*.` 소유자 이름은 그 아래 이름에 맞아야 합니다"
    );
    assert!(listed("b.a.wild.example"));
    assert!(
        !listed("wild.example"),
        "`*.` 소유자 이름은 그 이름 자체에는 맞지 않아야 합니다"
    );
}

#[test]
fn rpz_wildcard_cname_is_nodata() {
    let mut parts = EngineParts::default();
    parse_rpz_text("nd.example.com CNAME *.\n", &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(matches!(
        verdict(&eng, "nd.example.com."),
        FilterVerdict::Block(BlockResponse::NoData)
    ));
}

#[test]
/// If an exact owner covered subdomains, one allow rule would open the whole zone; if rpz-drop
/// were read as a CNAME, a name meant to be blocked would resolve to that name.
fn rpz_owner_scope_and_special_targets() {
    let mut parts = EngineParts::default();
    let rpz = "\
exact.example.com CNAME .
*.wild.example.com CNAME .
drop.example.com CNAME rpz-drop.
tcp.example.com CNAME rpz-tcp-only.
";
    parse_rpz_text(rpz, &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(matches!(
        verdict(&eng, "exact.example.com."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "sub.exact.example.com."),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict(&eng, "a.wild.example.com."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "drop.example.com."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "tcp.example.com."),
        FilterVerdict::Allow
    ));
}

#[test]
/// Silence chosen by a fetched zone makes a block look like an outage. A fixed response would
/// give clients different answers for the same block depending on the list format.
fn rpz_drop_answers_with_the_configured_block_response() {
    let mut parts = EngineParts::default();
    parse_rpz_text("drop.example.com CNAME rpz-drop.\n", &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::ZeroIp);
    assert!(matches!(
        verdict(&eng, "drop.example.com."),
        FilterVerdict::Block(BlockResponse::ZeroIp)
    ));
}

#[test]
fn rpz_subset() {
    let mut parts = EngineParts::default();
    let rpz = "\
; comment
bad.example.com CNAME .
rw.example.com A 9.9.9.9
ok.example.com CNAME rpz-passthru.
";
    parse_rpz_text(rpz, &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(matches!(
        verdict(&eng, "bad.example.com."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "rw.example.com."),
        FilterVerdict::Rewrite(_)
    ));
    assert!(matches!(
        verdict(&eng, "ok.example.com."),
        FilterVerdict::Allow
    ));
}
