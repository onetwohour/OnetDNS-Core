use super::*;
use std::net::Ipv4Addr;

/// `t` is minutes since Sunday 00:00.
fn input<'a>(client: &str, qname: &'a str, qtype: u16, t: u32) -> PolicyInput<'a> {
    PolicyInput {
        client: client.parse().unwrap(),
        qname,
        qtype,
        unix_time: 0,
        local_minute_of_week: t,
        transport: crate::QueryTransport::Do53Udp,
        client_id: None,
        authenticated: false,
    }
}

#[test]
fn cidr_match_v4() {
    let c = Cidr::parse("192.168.1.0/24").unwrap();
    assert!(c.contains("192.168.1.50".parse().unwrap()));
    assert!(!c.contains("192.168.2.50".parse().unwrap()));
    let host = Cidr::parse("10.0.0.5").unwrap();
    assert!(host.contains("10.0.0.5".parse().unwrap()));
    assert!(!host.contains("10.0.0.6".parse().unwrap()));
}

#[test]
fn suffix_is_label_bounded() {
    assert!(suffix_match("ads.example.com", "example.com"));
    assert!(suffix_match("example.com", "example.com"));
    assert!(!suffix_match("notexample.com", "example.com"));
    assert!(!suffix_match("example.com.evil.com", "example.com"));
}

#[test]
fn rule_combines_client_and_suffix() {
    let r = Rule::new(Action::Block)
        .with_clients(&["192.168.1.0/24".into()])
        .with_suffixes(&["social.example".into()]);
    let eng = RuleEngine::new(vec![r]);

    assert_eq!(
        eng.evaluate(&input("192.168.1.10", "x.social.example", 1, 0)),
        Action::Block
    );

    assert_eq!(
        eng.evaluate(&input("10.0.0.1", "x.social.example", 1, 0)),
        Action::Continue
    );

    assert_eq!(
        eng.evaluate(&input("192.168.1.10", "work.example", 1, 0)),
        Action::Continue
    );
}

#[test]
fn first_match_wins() {
    let allow = Rule::new(Action::Allow).with_suffixes(&["good.example".into()]);
    let block = Rule::new(Action::Block).with_suffixes(&["example".into()]);
    let eng = RuleEngine::new(vec![allow, block]);

    assert_eq!(
        eng.evaluate(&input("1.1.1.1", "good.example", 1, 0)),
        Action::Allow
    );

    assert_eq!(
        eng.evaluate(&input("1.1.1.1", "bad.example", 1, 0)),
        Action::Block
    );
}

#[test]
fn qtype_filter() {
    let r = Rule::new(Action::Refuse).with_qtypes(&[28]);
    let eng = RuleEngine::new(vec![r]);
    assert_eq!(
        eng.evaluate(&input("1.1.1.1", "a.com", 28, 0)),
        Action::Refuse
    );
    assert_eq!(
        eng.evaluate(&input("1.1.1.1", "a.com", 1, 0)),
        Action::Continue
    );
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
    let r = Rule::new(Action::Block).with_window(w);
    let eng = RuleEngine::new(vec![r]);
    assert_eq!(
        eng.evaluate(&input("1.1.1.1", "x", 1, wed_midnight)),
        Action::Block
    );
    assert_eq!(
        eng.evaluate(&input("1.1.1.1", "x", 1, wed_midnight + 120)),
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
    let r = Rule::new(Action::Rewrite(Ipv4Addr::new(10, 0, 0, 1)))
        .with_suffixes(&["router.lan".into()]);
    let eng = RuleEngine::new(vec![r]);
    assert_eq!(
        eng.evaluate(&input("1.1.1.1", "router.lan", 1, 0)),
        Action::Rewrite(Ipv4Addr::new(10, 0, 0, 1))
    );
}
