use onetdns_core::test_alloc::{kept, kept_blocks};
use onetdns_proto::RData;

use super::*;
use crate::engine::testing::{branching_names, least_room};
use crate::engine::BlockEngine;
use crate::loader::testing::{verdict, zone_of_addresses};

fn blocked(engine: &BlockEngine, asked: &str) -> bool {
    matches!(verdict(engine, asked), FilterVerdict::Block(_))
}

#[test]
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
otherrpz.example. 300 IN CNAME .
rpz.example.\t3600\tIN\tSOA\tns.rpz.example. admin.rpz.example. 1 3600 600 86400 60
",
        &mut parts,
    );
    assert_eq!(parts.rpz_ip.len(), 1, "rpz-ip 트리거 1건");
    assert!(parts.rpz_ip[0].net.contains(&"192.0.2.1".parse().unwrap()));
    assert_eq!(parts.rpz_nsdnames.len(), 1, "rpz-nsdname 트리거 1건");
    assert!(parts.rpz_nsdnames.lookup("ns.evil.example").is_some());
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    for (asked, expected) in [
        ("bad.example.", true),
        ("a.wild.example.", true),
        ("bad.example.rpz.example.", false),
        ("outside.example.", false),
        ("other.", false),
        ("rpz.example.", false),
    ] {
        assert_eq!(blocked(&eng, asked), expected, "{asked}");
    }
}

#[test]
fn the_header_of_a_saved_copy_is_no_record() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "# onetdns-rpz-url:https://zones.example/policy.rpz
# onetdns-last-modified: Tue, 29 Dec 2026 00:00:00 GMT
\u{feff}rpz.example. SOA ns admin (
# 3600 600 86400 60 )
bad.example.rpz.example. CNAME .
worse.example.rpz.example. CNAME (
. )
",
        &mut parts,
    );
    assert_eq!(parts.rpz_qnames.len(), 2);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(blocked(&eng, "bad.example.") && blocked(&eng, "worse.example."));
}

fn read_zone(zone: &str) -> RpzZones {
    let mut zones = RpzZones::default();
    zones.read_text(zone);
    zones
}

fn nets(kind: &str, target: &str) -> String {
    let hosts = (0x1000..0x3000).step_by(2);
    let nets = hosts.map(|host| format!("128.{host:x}.zz.d.2001.{kind} CNAME {target}\n"));
    nets.collect()
}

#[test]
fn zones_count_the_most_their_nets_can_hold() {
    let engine = |zones: RpzZones| {
        let mut parts = EngineParts::default();
        zones.build(&mut parts, usize::MAX).unwrap();
        BlockEngine::new(parts, BlockResponse::NxDomain)
    };
    let empty = || engine(RpzZones::default());
    let empty = [kept(empty), kept_blocks(empty)];
    for kind in ["rpz-ip", "rpz-client-ip", "rpz-nsip"] {
        let measured = [".", "walled.example."].map(|target| {
            let zone = nets(kind, target);
            let kept = kept(|| engine(read_zone(&zone))) - empty[0];
            let blocks = kept_blocks(|| engine(read_zone(&zone))) - empty[1];
            let counted = read_zone(&zone).held();
            assert!(
                kept <= counted && counted < blocks + blocks / 4,
                "{kind} {target}: {counted} 바이트로 셌지만 {kept} 바이트를 {blocks} 바이트에 쥡니다"
            );
            (counted, kept)
        });
        let [(counted, kept), (more_counted, more_kept)] = measured;
        assert!(more_counted - counted >= more_kept - kept, "{kind}");
    }
}

#[test]
fn a_zone_is_read_only_while_all_it_holds_fits() {
    let names = |mark: &str| -> String {
        let owners = branching_names(1 << 12).map(|name| format!("{name}{mark} CNAME .\n"));
        owners.collect()
    };
    for zone in [names(""), names(".rpz-nsdname"), nets("rpz-ip", ".")] {
        let mut whole = RpzZones::default();
        assert!(whole.read(zone.as_bytes(), usize::MAX).unwrap());
        let room = whole.held();
        assert!(RpzZones::default().read(zone.as_bytes(), room).unwrap());
        let mut part = RpzZones::default();
        assert!(!part.read(zone.as_bytes(), room / 3).unwrap());
        assert!(part.held() < room);
    }
}

#[test]
fn all_that_a_zone_builds_shares_the_room() {
    let owners = |count: usize, mark: &str| -> String {
        let owners = branching_names(count).map(|name| format!("{name}{mark} CNAME .\n"));
        owners.collect()
    };
    let nets = nets("rpz-ip", ".");
    for (qnames, nsdnames) in [
        (owners(1024, ""), owners(16, ".rpz-nsdname")),
        (owners(16, ""), zone_of_addresses(".rpz-nsdname")),
    ] {
        let least_qnames = least_room(|room| read_zone(&qnames).qnames.build(room).is_some());
        let least_nsdnames = least_room(|room| read_zone(&nsdnames).nsdnames.build(room).is_some());
        let built = read_zone(&qnames).qnames.build(usize::MAX).unwrap();
        let unread = read_zone(&nsdnames).nsdnames.held();
        let zone = [&*nets, &qnames, &nsdnames].concat();
        let whole = least_room(|room| {
            let zones = read_zone(&zone);
            zones.build(&mut EngineParts::default(), room).is_some()
        });
        let first = least_qnames + unread;
        let second = built.storage_bytes() + least_nsdnames;
        assert_eq!(first > second, nsdnames.contains("CNAME"));
        assert_eq!(whole, read_zone(&nets).nets_held() + first.max(second));
    }
}

#[test]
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
$Origin corp.example
host A 192.0.2.7
\tAAAA 2001:db8::7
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
fn a_directive_is_no_record() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "$INCLUDE a 192.0.2.1
rpz.example. SOA ns admin 1 3600 600 86400 60
bad.example.rpz.example. CNAME .
",
        &mut parts,
    );
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(blocked(&eng, "bad.example."));
}

#[test]
fn only_the_first_field_of_the_data_counts() {
    let mut parts = EngineParts::default();
    parse_rpz_text("bad.example CNAME . other.example.\n", &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(blocked(&eng, "bad.example."));
}

#[test]
fn an_address_that_leads_nowhere_blocks() {
    for (address, expected) in [
        ("A 0.0.0.0", true),
        ("A 127.0.0.1", true),
        ("AAAA ::", true),
        ("AAAA ::1", true),
        ("A 192.0.2.1", false),
    ] {
        let mut parts = EngineParts::default();
        parse_rpz_text(&format!("sunk.example {address}\n"), &mut parts);
        let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
        assert_eq!(blocked(&eng, "sunk.example."), expected, "{address}");
    }
}

#[test]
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
fn malformed_names_are_not_triggers() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "\
.. CNAME .
a..example CNAME .
bad!.example CNAME .
*.*.x.example CNAME .
rpz-nsdname CNAME .
..rpz-nsdname CNAME .
",
        &mut parts,
    );
    let triggers = parts.rpz_qnames.len() + parts.rpz_nsdnames.len();
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(!blocked(&eng, "."), "루트 질의를 막으면 안 됩니다");
    assert_eq!(triggers, 0, "잘못된 이름은 트리거가 아닙니다");
}

#[test]
fn a_ttl_starts_with_a_digit() {
    let taken: String = (0..=127)
        .map(char::from)
        .filter(|c| is_ttl_or_class(&c.to_string()))
        .collect();
    assert_eq!(taken, "0123456789");
}

#[test]
fn a_trigger_name_keeps_to_the_characters_of_a_host() {
    let taken: String = (0..=127)
        .map(char::from)
        .filter(|c| hostname(&format!("a{c}b")).is_some())
        .collect();
    assert_eq!(
        taken,
        "-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
    );
}

#[test]
fn a_label_may_hold_a_hyphen_or_an_underscore() {
    let mut parts = EngineParts::default();
    parse_rpz_text("_ad-s.Example CNAME .\n", &mut parts);
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(blocked(&eng, "_ad-s.example."));
}

#[test]
fn cname_targets_follow_the_origin() {
    let mut parts = EngineParts::default();
    parse_rpz_text(
        "$ORIGIN RPZ.Example.
$TTL 300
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
        eng.rpz_ns_verdict(&asked, &[Name::from_str(ns).unwrap()], [], [])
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
        ("+32.3.2.1.10", None),
        ("128.+1.zz.db8.2001", None),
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
    assert_eq!(parts.rpz_nsdnames.len(), 2, "rpz-nsdname 트리거 2건");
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
        eng.rpz_ns_verdict(&asked, &[Name::from_str(ns).unwrap()], [], [])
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
