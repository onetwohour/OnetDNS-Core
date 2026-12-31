use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::kept;
use onetdns_core::MatchStage;

use super::*;
use crate::engine::testing::{client, name};
use crate::loader::build_from_str;

fn asking<'a>(address: &str, id: Option<&'a str>) -> ClientInfo<'a> {
    ClientInfo {
        source_ip: address.parse().unwrap(),
        client_id: id.map(Into::into),
        ..client()
    }
}

fn net(negated: bool, net: &str) -> ClientCond {
    let net = net.parse().unwrap();
    ClientCond::Net { negated, net }
}

fn id(negated: bool, id: &str) -> ClientCond {
    let id = id.to_string();
    ClientCond::Id { negated, id }
}

#[test]
fn the_rules_count_what_their_index_holds() {
    type Clients = fn(u32) -> Vec<ClientCond>;
    let clients: [Clients; 6] = [
        |_| Vec::new(),
        |i| vec![net(false, &format!("10.0.{}.{}", i / 256, i % 256))],
        |i| vec![id(false, &format!("phone{i}"))],
        |i| {
            vec![
                net(false, &format!("2001:db8::{i:x}")),
                id(false, &format!("phone{i}")),
            ]
        },
        |i| {
            let host = |last| net(false, &format!("10.{last}.{}.{}", i / 256, i % 256));
            (0..16).map(host).collect()
        },
        |i| vec![net(true, &format!("10.0.{}.{}", i / 256, i % 256))],
    ];
    let label = ".abcdefgh".repeat(27);
    for (kind, clients) in clients.into_iter().enumerate() {
        for count in [1, 2, 5, 57, 1000] {
            let rules = (0..count).map(|i| ClientRule {
                domain: format!("name{i}{label}"),
                clients: clients(i),
                ..ClientRule::default()
            });
            let rules: Vec<ClientRule> = rules.collect();
            let spare = queue_entry_bytes::<ClientRule>() - size_of::<ClientRule>();
            let alone = kept(|| rules.clone()) + rules.len() * spare;
            let counted: usize = rules.iter().map(ClientRule::held).sum();
            let group_of_everyone = size_of::<Group>();
            let index = kept(|| ClientRuleIndex::new(&rules)) - group_of_everyone;
            assert!(
                alone + index <= counted && counted < alone + 6 * index,
                "{kind} {count}: {counted} 바이트로 셌지만 {alone} 과 {index} 바이트를 쥡니다"
            );
        }
    }
}

#[test]
fn a_rule_that_allows_wins_over_one_that_rewrites_and_that_over_one_that_blocks() {
    let forms = |rule: fn(&str) -> String| ["||name.example^", "/^name/"].map(rule);
    let blocks = forms(|form| format!("{form}$client=192.0.2.1"));
    let rewrites = forms(|form| format!("{form}$client=192.0.2.1,dnsrewrite=192.0.2.7"));
    let allows = forms(|form| format!("@@{form}$client=192.0.2.1"));
    let decided = |rules: &[&str]| {
        let engine = build_from_str(&rules.join("\n"), "", BlockResponse::NxDomain);
        let client = asking("192.0.2.1", None);
        let explained = engine.explain(&name("name.example"), RecordType::A, &client);
        explained.stage
    };
    for block in &blocks {
        assert_eq!(decided(&[block]), MatchStage::ClientRuleBlock);
        for rewrite in &rewrites {
            for rules in [[block, rewrite], [rewrite, block]] {
                let rules = rules.map(String::as_str);
                assert_eq!(decided(&rules), MatchStage::ClientRuleRewrite, "{rules:?}");
                for allow in &allows {
                    for rules in [[allow, rules[0], rules[1]], [rules[0], rules[1], allow]] {
                        assert_eq!(decided(&rules), MatchStage::ClientRuleAllow, "{rules:?}");
                    }
                }
            }
        }
    }
}

fn candidates(index: &ClientRuleIndex, client: &ClientInfo, key: &str) -> Vec<u32> {
    let lists = index.candidates(client, key);
    let lists = lists.inspect(|list| assert!(list.is_sorted()));
    lists.flatten().copied().collect()
}

#[test]
fn every_rule_that_applies_is_a_candidate() {
    let conditions = |negated| {
        [
            net(negated, "0.0.0.0/0"),
            net(negated, "10.0.0.0/8"),
            net(negated, "10.1.0.0/16"),
            net(negated, "10.1.2.3"),
            net(negated, "10.1.2.0/24"),
            net(negated, "192.0.2.0/24"),
            net(negated, "::/0"),
            net(negated, "2001:db8::/32"),
            id(negated, "tv"),
            id(negated, "phone"),
        ]
    };
    let domains = ["", "test", "a.test", "b.a.test", "other"];
    let addresses = [
        "10.1.2.3",
        "10.1.9.9",
        "10.9.9.9",
        "192.0.2.1",
        "203.0.113.1",
        "2001:db8::1",
        "::1",
    ];
    let mut rng = Rng::new(47);
    let mut applied = 0;
    for _ in 0..400 {
        let rules: Vec<ClientRule> = (0..rng.below(12))
            .map(|_| ClientRule {
                domain: domains[rng.below(5)].into(),
                clients: (0..rng.below(4))
                    .map(|_| conditions(rng.below(3) == 0)[rng.below(10)].clone())
                    .collect(),
                ..ClientRule::default()
            })
            .collect();
        let index = ClientRuleIndex::new(&rules);
        for address in addresses {
            for named in [None, Some("tv"), Some("car")] {
                for key in ["test", "b.a.test", "x.b.a.test", "ba.test", "other"] {
                    let client = asking(address, named);
                    let found = candidates(&index, &client, key);
                    for (rule, position) in rules.iter().zip(0..) {
                        let applies = rule.applies(key, RecordType::A, &client, &[]);
                        applied += usize::from(applies);
                        assert!(
                            !applies || found.contains(&position),
                            "{address} {named:?} {key} {rule:?}"
                        );
                    }
                }
            }
        }
    }
    assert!(applied > 1000, "{applied}");
}

#[test]
fn rules_for_other_clients_are_no_candidates() {
    let mut rules: Vec<ClientRule> = Vec::new();
    for number in 0..1000 {
        let address = format!("10.0.{}.{}", number / 256, number % 256);
        for clients in [
            vec![net(false, &address)],
            vec![
                id(false, &format!("phone{number}")),
                net(true, "10.0.0.0/8"),
            ],
        ] {
            rules.push(ClientRule {
                clients,
                ..ClientRule::default()
            });
        }
    }
    let index = ClientRuleIndex::new(&rules);
    let found = |address: &str, id| candidates(&index, &asking(address, id), "x.test");
    assert_eq!(found("10.0.3.7", None), [2 * 775]);
    assert_eq!(found("192.0.2.1", Some("phone9")), [19]);
    assert_eq!(found("10.0.0.1", Some("phone9")), [19, 2]);
    assert!(found("192.0.2.1", None).is_empty());
}

#[test]
fn a_rule_applies_where_all_its_conditions_hold() {
    let tags = ["Kids".to_string(), "tv".to_string()];
    let tag = |negated, name: &str| (negated, name.to_string());
    let rule = |clients: &[ClientCond], ctags: &[(bool, String)]| ClientRule {
        clients: clients.to_vec(),
        ctags: ctags.to_vec(),
        ..ClientRule::default()
    };
    let here = net(false, "10.0.0.0/8");
    let elsewhere = net(false, "192.0.2.0/24");
    for (rule, applies) in [
        (rule(&[], &[]), true),
        (rule(&[elsewhere.clone(), here.clone()], &[]), true),
        (rule(std::slice::from_ref(&elsewhere), &[]), false),
        (rule(&[here.clone(), net(true, "10.1.0.0/16")], &[]), false),
        (rule(&[net(true, "192.0.2.0/24")], &[]), true),
        (rule(&[net(true, "10.0.0.0/8")], &[]), false),
        (
            rule(&[elsewhere.clone(), net(true, "192.0.2.9")], &[]),
            false,
        ),
        (rule(&[id(false, "tablet")], &[]), true),
        (rule(&[id(true, "tablet"), here.clone()], &[]), false),
        (rule(&[], &[tag(false, "kids")]), true),
        (rule(&[], &[tag(false, "guest")]), false),
        (rule(&[], &[tag(true, "guest")]), true),
        (rule(&[], &[tag(false, "kids"), tag(true, "tv")]), false),
        (rule(&[elsewhere], &[tag(false, "kids")]), false),
        (rule(&[here], &[tag(false, "guest")]), false),
    ] {
        let client = asking("10.1.2.3", Some("tablet"));
        let found = rule.applies("x.test", RecordType::A, &client, &tags);
        assert_eq!(found, applies, "{rule:?}");
    }
    let rule = ClientRule {
        domain: "test".into(),
        types: Some(TypeSet::only(vec![RecordType::MX])),
        denyallow: vec!["a.test".into()],
        ..ClientRule::default()
    };
    for (key, qtype, applies) in [
        ("x.test", RecordType::MX, true),
        ("x.test", RecordType::A, false),
        ("b.a.test", RecordType::MX, false),
        ("ba.test", RecordType::MX, true),
        ("other", RecordType::MX, false),
    ] {
        assert_eq!(rule.applies(key, qtype, &client(), &[]), applies, "{key}");
    }
}
