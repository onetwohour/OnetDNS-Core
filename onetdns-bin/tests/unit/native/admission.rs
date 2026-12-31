use onetdns_core::RateDecision::{Permit, Throttle};
use onetdns_core::{AclDecision, ClientInfo, DropReason, Transport};

use super::*;

fn client(ip: &str) -> ClientInfo<'static> {
    ClientInfo {
        source_ip: ip.parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    }
}

#[test]
fn an_unlisted_client_is_refused_or_dropped_as_configured() {
    let mut cfg = Config::default();
    let stranger = client("203.0.113.1");
    let refusing = Admission::new(&cfg).acl;
    assert_eq!(
        refusing.check(&stranger),
        AclDecision::Deny,
        "대조군이 무효입니다: 기본값은 거부여야 합니다"
    );
    assert_eq!(refusing.drops(stranger.source_ip), None);

    cfg.acl_unlisted = AclUnlisted::Drop;
    let dropping = Admission::new(&cfg).acl;
    let unlisted = DropReason::Unlisted;
    assert_eq!(dropping.check(&stranger), AclDecision::Drop(unlisted));
    assert_eq!(dropping.drops(stranger.source_ip), Some(unlisted));
    assert_eq!(
        dropping.drops("192.168.1.10".parse().unwrap()),
        None,
        "허용 목록의 주소를 버렸습니다"
    );
}

#[test]
fn a_dropped_client_gets_nothing_even_when_allowed() {
    let mut cfg = Config::default();
    cfg.acl_drop = vec!["192.168.1.0/24".parse().unwrap()];
    let acl = Admission::new(&cfg).acl;
    let (dropped, kept) = (client("192.168.1.10"), client("192.168.2.10"));
    assert!(matches!(acl.check(&dropped), AclDecision::Drop(_)));
    assert_eq!(acl.check(&kept), AclDecision::Allow);
}

#[test]
fn an_exempt_client_spends_neither_limit() {
    let limits: [fn(&mut Config) -> (&mut u32, &mut u32); 2] = [
        |cfg| (&mut cfg.rate_limit_per_sec, &mut cfg.rate_limit_burst),
        |cfg| (&mut cfg.subnet_rrl_per_sec, &mut cfg.subnet_rrl_burst),
    ];
    for limit in limits {
        let mut cfg = Config::default();
        let (rate, burst) = limit(&mut cfg);
        (*rate, *burst) = (1, 1);
        cfg.rate_limit_allow = vec!["192.0.2.1/32".parse().unwrap()];
        let limiters = Admission::new(&cfg).limiters;
        let (exempt, other) = (client("192.0.2.1"), client("192.0.2.2"));
        for _ in 0..3 {
            assert_eq!(limiters.check(&exempt), Permit);
        }
        assert_eq!(limiters.check(&other), Permit);
        assert_eq!(limiters.check(&other), Throttle);
    }
}

#[test]
fn a_change_replaces_only_what_it_names() {
    let mut cfg = Config::default();
    cfg.rate_limit_per_sec = 1;
    cfg.rate_limit_burst = 1;
    let running = Admission::new(&cfg);
    let neighbor = client("192.168.1.10");
    assert_eq!(running.limiters.check(&neighbor), Permit);

    cfg.acl_deny = vec!["192.168.1.0/24".parse().unwrap()];
    let denying = running.changed(&cfg, &[ApplyGroup::Acl]);
    assert_eq!(denying.acl.check(&neighbor), AclDecision::Deny);
    assert_eq!(
        denying.limiters.check(&neighbor),
        Throttle,
        "접근 규칙만 바꿨는데 이미 쓴 몫을 돌려줬습니다"
    );

    let refilled = running.changed(&cfg, &[ApplyGroup::RateLimit]);
    assert_eq!(refilled.acl.check(&neighbor), AclDecision::Allow);
    assert_eq!(refilled.limiters.check(&neighbor), Permit);
}

#[test]
fn without_a_config_nobody_is_admitted() {
    let decision = Admission::default().acl.check(&client("192.168.1.10"));
    assert_eq!(decision, AclDecision::Deny);
}

#[test]
fn a_client_over_its_own_limit_leaves_its_subnet_budget() {
    let mut cfg = Config::default();
    cfg.subnet_rrl_per_sec = 1;
    cfg.subnet_rrl_burst = 3;
    cfg.rate_limit_per_sec = 1;
    cfg.rate_limit_burst = 1;
    let limiters = Admission::new(&cfg).limiters;

    assert_eq!(limiters.check(&client("192.0.2.1")), Permit);
    for _ in 0..5 {
        assert_eq!(limiters.check(&client("192.0.2.1")), Throttle);
    }
    assert_eq!(
        limiters.check(&client("192.0.2.2")),
        Permit,
        "막힌 질의는 같은 /24 의 몫을 쓰지 않아야 합니다"
    );
    assert_eq!(limiters.check(&client("192.0.2.3")), Permit);
    assert_eq!(
        limiters.check(&client("192.0.2.4")),
        Throttle,
        "대조군이 무효입니다: /24 의 몫 3 을 다 쓰면 막아야 합니다"
    );
}
