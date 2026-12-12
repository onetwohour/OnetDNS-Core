use super::*;
use onetdns_core::{BlockResponse, ClientInfo, FilterEngine};
use onetdns_proto::RecordType;

use crate::engine::testing::{client, engine_with, name};
use crate::engine::{ClientPolicy, EngineParts};

/// An engine with these rpz-nsdname rules: owner name, whether it had `*.`, verdict.
fn nsdname_engine(rules: &[(&str, bool, FilterVerdict)]) -> BlockEngine {
    let mut parts = EngineParts::default();
    for (domain, subdomains, verdict) in rules {
        parts
            .rpz_nsdname
            .push(RpzNameRule::new(domain, *subdomains, verdict.clone()).unwrap());
    }
    engine_with(parts)
}

#[test]
fn rpz_ip_matches_answer_ip() {
    let mut parts = EngineParts::default();
    parts.rpz_ip.push(RpzIpRule::new(
        "203.0.113.0/24".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
    ));
    let eng = engine_with(parts);
    assert!(eng.has_rpz_ip());
    assert!(eng.answer_rule(["203.0.113.5".parse().unwrap()]).is_some());
    assert!(eng.answer_rule(["8.8.8.8".parse().unwrap()]).is_none());
}

/// The block response of the rpz-ip rule these answer addresses trigger.
fn answer_ip_verdict(rules: &[(&str, BlockResponse)], answers: &[&str]) -> Option<BlockResponse> {
    let mut parts = EngineParts::default();
    for (net, response) in rules {
        parts.rpz_ip.push(RpzIpRule::new(
            net.parse().unwrap(),
            FilterVerdict::Block(*response),
        ));
    }
    let eng = engine_with(parts);
    match eng.answer_rule(answers.iter().map(|ip| ip.parse().unwrap())) {
        Some(FilterVerdict::Block(response)) => Some(*response),
        _ => None,
    }
}

#[test]
fn rpz_ip_takes_the_longest_prefix_over_all_answer_addresses() {
    let rules = [
        ("203.0.113.0/24", BlockResponse::NxDomain),
        ("198.51.100.7/32", BlockResponse::Refused),
    ];
    for answers in [
        ["203.0.113.5", "198.51.100.7"],
        ["198.51.100.7", "203.0.113.5"],
    ] {
        assert_eq!(
            answer_ip_verdict(&rules, &answers),
            Some(BlockResponse::Refused),
            "답 주소의 순서와 상관없이 접두사가 가장 긴 규칙이 이겨야 합니다: {answers:?}"
        );
    }
}

#[test]
fn rpz_ip_counts_an_ipv4_prefix_inside_ipv6() {
    let rules = [
        ("192.0.2.0/24", BlockResponse::NxDomain),
        ("2001:db8::/64", BlockResponse::Refused),
    ];
    assert_eq!(
        answer_ip_verdict(&rules, &["2001:db8::1", "192.0.2.1"]),
        Some(BlockResponse::NxDomain),
        "IPv4 /24 는 IPv6 안에서 /120 으로 세어 /64 보다 길어야 합니다"
    );
}

#[test]
fn rpz_ip_breaks_a_prefix_tie_with_the_smallest_address() {
    let rules = [
        ("198.51.100.0/24", BlockResponse::Refused),
        ("192.0.2.0/24", BlockResponse::NxDomain),
        ("2001:db8::1/128", BlockResponse::NoData),
        ("203.0.113.9/32", BlockResponse::Refused),
    ];
    for answers in [["198.51.100.1", "192.0.2.1"], ["192.0.2.1", "198.51.100.1"]] {
        assert_eq!(
            answer_ip_verdict(&rules, &answers),
            Some(BlockResponse::NxDomain),
            "{answers:?}"
        );
    }
    // ::ffff:203.0.113.9 sorts before 2001:db8::1.
    for answers in [
        ["2001:db8::1", "203.0.113.9"],
        ["203.0.113.9", "2001:db8::1"],
    ] {
        assert_eq!(
            answer_ip_verdict(&rules, &answers),
            Some(BlockResponse::Refused),
            "{answers:?}"
        );
    }
}

#[test]
fn rpz_ns_matches_name_and_ip() {
    let mut parts = EngineParts::default();
    parts.rpz_nsdname.push(
        RpzNameRule::new(
            "evil-ns.example",
            true,
            FilterVerdict::Block(BlockResponse::NxDomain),
        )
        .unwrap(),
    );
    parts.rpz_nsip.push(RpzIpRule::new(
        "192.0.2.0/24".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
    ));
    let eng = engine_with(parts);
    assert!(eng.has_rpz_ns());

    let ns = vec![name("a.evil-ns.example.")];
    assert!(eng.nameserver_rule(&ns, &[]).is_some());

    assert!(eng
        .nameserver_rule(&[], &["192.0.2.50".parse().unwrap()])
        .is_some());

    assert!(eng
        .nameserver_rule(&[name("good.example.")], &["8.8.8.8".parse().unwrap()])
        .is_none());
}

#[test]
fn rpz_nsdname_preserves_raw_name_octets() {
    let eng = nsdname_engine(&[("�", false, FilterVerdict::Block(BlockResponse::NxDomain))]);
    let configured = Name::from_str("�").unwrap();
    let raw = Name::from_labels(vec![vec![0xff]]).unwrap();

    assert!(eng.nameserver_rule(&[configured], &[]).is_some());
    assert!(eng.nameserver_rule(&[raw], &[]).is_none());
}

#[test]
fn rpz_nsip_takes_the_longest_prefix() {
    let mut parts = EngineParts::default();
    parts.rpz_nsip.push(RpzIpRule::new(
        "192.0.0.0/8".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
    ));
    parts.rpz_nsip.push(RpzIpRule::new(
        "192.0.2.0/24".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::Refused),
    ));
    let eng = engine_with(parts);

    assert!(matches!(
        eng.nameserver_rule(
            &[],
            &["192.1.1.1".parse().unwrap(), "192.0.2.9".parse().unwrap()]
        ),
        Some(FilterVerdict::Block(BlockResponse::Refused))
    ));
}

#[test]
fn rpz_nsdname_beats_rpz_nsip() {
    let mut parts = EngineParts::default();
    parts.rpz_nsip.push(RpzIpRule::new(
        "192.0.2.0/24".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
    ));
    parts
        .rpz_nsdname
        .push(RpzNameRule::new("ns.example", false, FilterVerdict::Allow).unwrap());
    let eng = engine_with(parts);
    let address = ["192.0.2.1".parse().unwrap()];

    assert!(
        matches!(
            eng.nameserver_rule(&[name("ns.example.")], &address),
            Some(FilterVerdict::Allow)
        ),
        "NS 이름 규칙이 NS 주소 규칙보다 앞서야 합니다"
    );
    assert!(matches!(
        eng.nameserver_rule(&[name("other.example.")], &address),
        Some(FilterVerdict::Block(BlockResponse::NxDomain))
    ));
}

#[test]
fn rpz_nsdname_exact_owner_beats_the_nearest_wildcard() {
    let eng = nsdname_engine(&[
        ("ns.evil.example", false, FilterVerdict::Allow),
        (
            "evil.example",
            true,
            FilterVerdict::Block(BlockResponse::Refused),
        ),
        (
            "example",
            true,
            FilterVerdict::Block(BlockResponse::NxDomain),
        ),
    ]);
    let verdict = |ns: &str| eng.nameserver_rule(&[name(ns)], &[]);

    assert!(
        matches!(verdict("ns.evil.example."), Some(FilterVerdict::Allow)),
        "정확한 소유자 이름이 와일드카드보다 앞서야 합니다"
    );
    assert!(
        matches!(
            verdict("a.ns.evil.example."),
            Some(FilterVerdict::Block(BlockResponse::Refused))
        ),
        "정확한 소유자 이름은 그 아래 이름에 맞지 않고, 가장 가까운 와일드카드가 이겨야 합니다"
    );
    assert!(
        matches!(
            verdict("evil.example."),
            Some(FilterVerdict::Block(BlockResponse::NxDomain))
        ),
        "`*.` 소유자 이름은 그 이름 자체에는 맞지 않아야 합니다"
    );
    assert!(verdict("example.").is_none());
}

#[test]
fn rpz_nsdname_on_several_nameservers_takes_the_last_in_canonical_order() {
    let eng = nsdname_engine(&[
        (
            "example",
            true,
            FilterVerdict::Block(BlockResponse::NxDomain),
        ),
        (
            "evil.example",
            true,
            FilterVerdict::Block(BlockResponse::Refused),
        ),
    ]);
    // In canonical order a.evil.example sorts after b.example and before ns.example.
    for (servers, expected) in [
        (["b.example.", "a.evil.example."], BlockResponse::Refused),
        (["a.evil.example.", "ns.example."], BlockResponse::NxDomain),
    ] {
        for order in [[0, 1], [1, 0]] {
            let names = order.map(|at| name(servers[at]));
            let verdict = eng.nameserver_rule(&names, &[]);
            assert!(
                matches!(verdict, Some(FilterVerdict::Block(got)) if *got == expected),
                "{names:?}: {verdict:?}"
            );
        }
    }
}

#[test]
fn rpz_nsdname_ignores_case_and_keeps_the_later_rule_on_one_owner() {
    let eng = nsdname_engine(&[
        (
            "Evil.Example",
            true,
            FilterVerdict::Block(BlockResponse::NxDomain),
        ),
        (
            "evil.example",
            true,
            FilterVerdict::Block(BlockResponse::Refused),
        ),
        ("EXAMPLE", true, FilterVerdict::Allow),
        ("Mail.Example", false, FilterVerdict::Drop),
    ]);
    assert!(
        matches!(
            eng.nameserver_rule(&[name("NS1.EVIL.example.")], &[]),
            Some(FilterVerdict::Block(BlockResponse::Refused))
        ),
        "대소문자만 다른 규칙 중 나중 규칙이 이겨야 합니다"
    );
    assert!(matches!(
        eng.nameserver_rule(&[name("ns.other.EXAMPLE.")], &[]),
        Some(FilterVerdict::Allow)
    ));
    assert!(matches!(
        eng.nameserver_rule(&[name("MAIL.example.")], &[]),
        Some(FilterVerdict::Drop)
    ));
    assert!(eng.nameserver_rule(&[name("example.net.")], &[]).is_none());
}

/// Blocks the answer address 192.0.2.7 and the nameserver ns.evil.example, and has triggers of
/// higher kinds: on query names, and on the client address 192.0.2.9.
const RANKED_ZONE: &str = "ok.example CNAME rpz-passthru.
*.wild.example CNAME rpz-passthru.
listed.example CNAME .
32.7.2.0.192.rpz-ip CNAME .
ns.evil.example.rpz-nsdname CNAME .
32.9.2.0.192.rpz-client-ip CNAME rpz-passthru.
";

#[test]
/// RPZ ranks trigger kinds: one on the query name decides before one on an answer address or a
/// nameserver, whatever its action and even when a list rule overrode that action.
fn a_query_name_trigger_outranks_answer_and_nameserver_rules() {
    let mut parts = EngineParts::default();
    crate::parse_rpz_text(RANKED_ZONE, &mut parts);
    parts.allow.add_exact("listed.example");
    let eng = engine_with(parts);
    assert!(
        matches!(
            eng.verdict(&name("listed.example."), RecordType::A, &client()),
            FilterVerdict::Allow
        ),
        "목록 허용이 RPZ 차단을 이겨 이 이름은 해석되어야 합니다"
    );

    let answer: [IpAddr; 1] = ["192.0.2.7".parse().unwrap()];
    let ns = [name("ns.evil.example.")];
    for (asked, outranked) in [
        ("ok.example.", true),
        ("a.wild.example.", true),
        ("listed.example.", true),
        ("wild.example.", false),
        ("other.example.", false),
    ] {
        let q = name(asked);
        assert_eq!(
            eng.client(client()).rpz_ip_verdict(&q, answer).is_none(),
            outranked,
            "답 주소 규칙: {asked}"
        );
        assert_eq!(
            eng.rpz_ns_verdict(&q, &ns, &[], []).is_none(),
            outranked,
            "NS 규칙: {asked}"
        );
    }
}

#[test]
/// A trigger on the client's address outranks one on an answer address, and a client whose
/// filtering is off gets none.
fn a_client_trigger_or_disabled_filtering_outranks_an_answer_rule() {
    let mut parts = EngineParts::default();
    crate::parse_rpz_text(RANKED_ZONE, &mut parts);
    let off = ClientPolicy::new(vec!["198.51.100.1/32".parse().unwrap()], &[], &[], true);
    let eng = engine_with(parts).with_clients(vec![off]);
    let answer: [IpAddr; 1] = ["192.0.2.7".parse().unwrap()];
    let q = name("other.example.");
    for (source, outranked) in [
        ("192.0.2.9", true),
        ("198.51.100.1", true),
        ("127.0.0.1", false),
    ] {
        let from = ClientInfo {
            source_ip: source.parse().unwrap(),
            ..client()
        };
        assert_eq!(
            eng.client(from).rpz_ip_verdict(&q, answer).is_none(),
            outranked,
            "{source}"
        );
    }
}

#[test]
fn an_answer_address_rule_outranks_a_nameserver_rule() {
    let mut parts = EngineParts::default();
    parts.rpz_nsdname.push(
        RpzNameRule::new(
            "ns.evil.example",
            false,
            FilterVerdict::Block(BlockResponse::NxDomain),
        )
        .unwrap(),
    );
    parts.rpz_ip.push(RpzIpRule::new(
        "192.0.2.7/32".parse().unwrap(),
        FilterVerdict::Allow,
    ));
    let eng = engine_with(parts);
    let (q, ns) = (name("www.example."), [name("ns.evil.example.")]);
    let verdict = |answer: &str| eng.rpz_ns_verdict(&q, &ns, &[], [answer.parse().unwrap()]);

    assert!(
        verdict("192.0.2.7").is_none(),
        "답 주소 규칙(rpz-ip)이 맞으면 NS 이름 규칙은 물러나야 합니다"
    );
    assert!(matches!(
        verdict("192.0.2.8"),
        Some(FilterVerdict::Block(BlockResponse::NxDomain))
    ));
}
