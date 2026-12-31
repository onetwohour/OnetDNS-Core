use super::*;
use onetdns_core::fuzz::Rng;
use std::net::{IpAddr, Ipv4Addr};

fn name(text: &str) -> Name {
    Name::from_str(text).unwrap()
}

/// `t` is minutes since Sunday 00:00.
fn ask(engine: &RuleEngine, client: &str, qname: &str, qtype: u16, t: u32) -> Action {
    engine.evaluate(&input(client.parse().unwrap(), &name(qname), qtype, t))
}

fn input(client: IpAddr, qname: &Name, qtype: u16, t: u32) -> PolicyInput<'_> {
    PolicyInput {
        client,
        qname,
        qtype,
        unix_time: 0,
        local_minute_of_week: t,
        transport: crate::QueryTransport::Do53Udp,
        client_id: None,
        authenticated: false,
    }
}

fn on(action: Action, suffix: &str) -> Rule {
    Rule {
        suffixes: vec![name(suffix)],
        ..Rule::new(action)
    }
}

#[test]
fn a_rule_covers_whole_labels_in_any_case() {
    let engine = RuleEngine::new(vec![on(Action::Block, "Example.com")]).unwrap();
    for (qname, action) in [
        ("example.com", Action::Block),
        ("ADS.example.COM", Action::Block),
        ("notexample.com", Action::Continue),
        ("example.com.evil.com", Action::Continue),
        ("com", Action::Continue),
    ] {
        assert_eq!(ask(&engine, "1.1.1.1", qname, 1, 0), action, "{qname}");
    }

    let every = RuleEngine::new(vec![on(Action::Block, ".")]).unwrap();
    assert_eq!(ask(&every, "1.1.1.1", "a.example", 1, 0), Action::Block);
    assert_eq!(ask(&every, "1.1.1.1", ".", 1, 0), Action::Block);
}

#[test]
fn rule_combines_client_and_suffix() {
    let engine = RuleEngine::new(vec![Rule {
        clients: vec!["192.168.1.0/24".parse().unwrap()],
        ..on(Action::Block, "social.example")
    }])
    .unwrap();
    assert_eq!(
        ask(&engine, "192.168.1.10", "x.social.example", 1, 0),
        Action::Block
    );
    assert_eq!(
        ask(&engine, "10.0.0.1", "x.social.example", 1, 0),
        Action::Continue
    );
    assert_eq!(
        ask(&engine, "192.168.1.10", "work.example", 1, 0),
        Action::Continue
    );
}

#[test]
fn first_match_wins() {
    let engine = RuleEngine::new(vec![
        on(Action::Allow, "good.example"),
        on(Action::Block, "example"),
        on(Action::Refuse, "late.example"),
    ])
    .unwrap();
    for (qname, action) in [
        ("good.example", Action::Allow),
        ("bad.example", Action::Block),
        ("late.example", Action::Block),
    ] {
        assert_eq!(ask(&engine, "1.1.1.1", qname, 1, 0), action, "{qname}");
    }
}

#[test]
fn qtype_filter() {
    let engine = RuleEngine::new(vec![Rule {
        qtypes: vec![28],
        ..Rule::new(Action::Refuse)
    }])
    .unwrap();
    assert_eq!(ask(&engine, "1.1.1.1", "a.com", 28, 0), Action::Refuse);
    assert_eq!(ask(&engine, "1.1.1.1", "a.com", 1, 0), Action::Continue);
}

#[test]
fn time_window_weekday_and_minute() {
    let wed_midnight = 3 * 1_440u32;

    let w = TimeWindow {
        days: 1 << 3,
        start_min: 0,
        end_min: 60,
    };
    assert!(w.contains(wed_midnight));

    assert!(!w.contains(wed_midnight + 120));

    assert!(!w.contains(wed_midnight + 1_440));
    let engine = RuleEngine::new(vec![Rule {
        window: Some(w),
        ..Rule::new(Action::Block)
    }])
    .unwrap();
    assert_eq!(ask(&engine, "1.1.1.1", "x", 1, wed_midnight), Action::Block);
    assert_eq!(
        ask(&engine, "1.1.1.1", "x", 1, wed_midnight + 120),
        Action::Continue
    );
}

#[test]
fn time_window_across_midnight_uses_previous_weekday() {
    let w = TimeWindow {
        days: 1 << 5,
        start_min: 22 * 60,
        end_min: 2 * 60,
    };

    assert!(w.contains(5 * 1_440 + 23 * 60));

    assert!(w.contains(6 * 1_440 + 60));

    assert!(!w.contains(5 * 1_440 + 60));

    assert!(!w.contains(6 * 1_440 + 23 * 60));
}

#[test]
fn rewrite_action_carries_ip() {
    let rewrite = Action::Rewrite(Ipv4Addr::new(10, 0, 0, 1));
    let engine = RuleEngine::new(vec![on(rewrite, "router.lan")]).unwrap();
    assert_eq!(ask(&engine, "1.1.1.1", "router.lan", 1, 0), rewrite);
}

fn one_by_one(rules: &[Rule], input: &PolicyInput) -> Action {
    let matches = |rule: &&Rule| {
        (rule.clients.is_empty() || rule.clients.iter().any(|net| net.contains(&input.client)))
            && (rule.suffixes.is_empty()
                || rule
                    .suffixes
                    .iter()
                    .any(|suffix| input.qname.ends_with_ignore_case(suffix)))
            && (rule.qtypes.is_empty() || rule.qtypes.contains(&input.qtype))
            && rule
                .window
                .is_none_or(|window| window.contains(input.local_minute_of_week))
    };
    let first = rules.iter().find(matches);
    first.map_or(Action::Continue, |rule| rule.action)
}

#[test]
fn the_index_decides_what_checking_every_rule_would() {
    let mut rng = Rng::new(0x302);
    let mut below = |n: usize| rng.below(n);
    let names: Vec<Name> = [
        ".", "a", "b", "a.a", "b.a", "a.b", "a.a.a", "b.a.a", "a.b.a", "B.b.A", "a.b.a.b",
    ]
    .iter()
    .map(|text| name(text))
    .collect();
    let nets: Vec<IpNet> = [
        "0.0.0.0/0",
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.1.2.0/24",
        "10.1.2.3/32",
        "10.1.2.4/31",
        "::/0",
        "2001:db8::/32",
        "2001:db8::/64",
        "2001:db8::1/128",
    ]
    .iter()
    .map(|text| text.parse().unwrap())
    .collect();
    let clients: Vec<IpAddr> = [
        "10.1.2.3",
        "10.1.2.4",
        "10.1.2.9",
        "10.1.9.9",
        "10.9.9.9",
        "192.0.2.1",
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8:1::1",
        "2001:db9::1",
    ]
    .iter()
    .map(|text| text.parse().unwrap())
    .collect();
    for _ in 0..500 {
        let rules: Vec<Rule> = (0..below(12))
            .map(|number| Rule {
                action: Action::Rewrite(Ipv4Addr::from(number as u32)),
                clients: (0..below(3)).map(|_| nets[below(nets.len())]).collect(),
                suffixes: (0..below(3))
                    .map(|_| names[below(names.len())].clone())
                    .collect(),
                qtypes: (0..below(2)).map(|_| 1 + below(2) as u16).collect(),
                window: (below(4) == 0).then_some(TimeWindow {
                    days: 1,
                    start_min: 0,
                    end_min: 60,
                }),
            })
            .collect();
        let engine = RuleEngine::new(rules.clone()).unwrap();
        for qname in &names {
            for client in &clients {
                for qtype in [1, 2] {
                    for t in [0, 90] {
                        let input = input(*client, qname, qtype, t);
                        assert_eq!(
                            engine.evaluate(&input),
                            one_by_one(&rules, &input),
                            "{client} {qname} {qtype} {t} {rules:?}"
                        );
                    }
                }
            }
        }
    }
}
