use super::*;
use crate::engine::BlockEngine;
use crate::loader::testing::verdict;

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
