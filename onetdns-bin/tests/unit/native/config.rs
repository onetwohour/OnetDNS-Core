use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::path::PathBuf;
use std::sync::Arc;

use onetdns_config::{BackendKind, Config, CookieMode, EcsMode};
use onetdns_core::RateLimiter;
use onetdns_security::IpAcl;

use crate::{config::keys, native};

#[test]
/// A displayed name that does not read back is silently filtered and the caller falls back to A;
/// a CAA query would get an answer about A without a single error.
fn every_displayed_qtype_name_parses_back_to_its_own_number() {
    for number in 0u16..=u16::MAX {
        let rtype = onetdns_proto::RecordType(number);
        if rtype.name() == "UNKNOWN" {
            continue;
        }
        assert_eq!(
            qtype_numbers(&[rtype.name().to_string()]),
            vec![number],
            "{} 약칭이 자기 번호로 읽히지 않습니다",
            rtype.name()
        );
    }
    assert_eq!(qtype_numbers(&["TYPE99".to_string()]), vec![99]);
    assert_eq!(qtype_numbers(&["caa".to_string()]), vec![257]);
    assert_eq!(qtype_numbers(&[" 52 ".to_string()]), vec![52]);
    assert!(qtype_numbers(&["NOSUCHTYPE".to_string()]).is_empty());
}

#[test]
/// The query command asks for any registered type, as the server answers any.
fn query_command_reads_every_registered_type() {
    use onetdns_proto::RecordType;
    assert_eq!(parse_qtype(Some("https")).unwrap(), RecordType::HTTPS);
    assert_eq!(parse_qtype(Some("TYPE52")).unwrap(), RecordType::TLSA);
    assert_eq!(parse_qtype(None).unwrap(), RecordType::A);
    assert!(parse_qtype(Some("NOSUCHTYPE")).is_err());
}

#[test]
fn a_policy_window_reads_its_times_as_the_config_check_does() {
    let window =
        |start: &str, end: &str| parse_time_window(&[], &Some(start.into()), &Some(end.into()));
    let read = window(" 08:00", "09:00 ").expect("설정 검사가 받는 시각을 읽지 못했습니다");
    assert_eq!((read.start_min, read.end_min), (480, 540));
    assert!(window("65535:65535", "09:00").is_none());
}

#[test]
/// The bit is set in one place and read in another, so changing only one would shift every time
/// window rule by a day while each unit test still passes.
fn policy_time_window_day_names_match_the_local_weekday_fold() {
    let window = parse_time_window(
        &["fri".to_string()],
        &Some("22:00".to_string()),
        &Some("02:00".to_string()),
    )
    .expect("금요일 밤 구간을 읽지 못했습니다");
    let engine = onetdns_policy::RuleEngine::new(vec![onetdns_policy::Rule::new(
        onetdns_policy::Action::Block,
    )
    .with_window(window)]);
    let at = |minute_of_week: u32| onetdns_policy::PolicyInput {
        client: "192.0.2.1".parse().unwrap(),
        qname: "x.example",
        qtype: 1,
        unix_time: 0,
        local_minute_of_week: minute_of_week,
        transport: onetdns_policy::QueryTransport::Do53Udp,
        client_id: None,
        authenticated: false,
    };
    const THURSDAY: u32 = 4 * 1_440;
    const FRIDAY: u32 = 5 * 1_440;
    const SATURDAY: u32 = 6 * 1_440;

    assert_eq!(
        engine.evaluate(&at(FRIDAY + 23 * 60)),
        onetdns_policy::Action::Block,
        "금요일 23시가 금요일 밤 구간에 들어가지 않음"
    );

    assert_eq!(
        engine.evaluate(&at(SATURDAY + 60)),
        onetdns_policy::Action::Block,
        "자정을 넘긴 토요일 1시가 전날 구간에 들어가지 않음"
    );

    assert_eq!(
        engine.evaluate(&at(THURSDAY + 23 * 60)),
        onetdns_policy::Action::Continue,
        "목요일 23시가 금요일 구간에 걸림"
    );
}

#[test]
fn schedule_and_policy_day_masks_agree() {
    for (index, name) in ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]
        .iter()
        .enumerate()
    {
        let schedule = days_mask(std::slice::from_ref(&(*name).to_string()));
        let policy = parse_time_window(
            std::slice::from_ref(&(*name).to_string()),
            &Some("09:00".to_string()),
            &Some("18:00".to_string()),
        )
        .expect("요일 하나짜리 구간을 읽지 못했습니다")
        .days;
        assert_eq!(
            schedule,
            1u8 << index,
            "{name}의 서비스 시간표 비트가 다릅니다"
        );
        assert_eq!(
            policy, schedule,
            "{name}의 정책 규칙 비트가 서비스 시간표와 다릅니다"
        );
    }
}

#[test]
/// A vanished rule leaves the operator believing it applies.
fn invalid_update_policy_name_cannot_disappear_silently() {
    let mut cfg = Config::default();
    cfg.update_policy.push(onetdns_config::UpdatePolicyRule {
        action: "grant".to_string(),
        identity: "bad..identity".to_string(),
        name: "*".to_string(),
        types: vec!["A".to_string()],
    });
    assert!(build_update_policy(&cfg).is_err());
}

#[test]
/// Requests look these up before any check passes: names without case, networks by address.
fn authority_settings_find_what_the_config_names() {
    let mut cfg = Config::default();
    for name in ["one.key", "two.key"] {
        cfg.tsig_keys.push(onetdns_config::TsigKeyConfig {
            name: name.to_string(),
            secret: "AAAAAAAAAAAAAAAAAAAAAA==".to_string().into(),
        });
    }
    cfg.secondary.push(onetdns_config::SecondaryZone {
        origin: "Sec.Test".to_string(),
        primary: Some("192.0.2.1".parse().unwrap()),
        tsig_key: Some("ONE.key".to_string()),
        ..Default::default()
    });
    cfg.catalog.push(onetdns_config::SecondaryZone {
        origin: "cat.test".to_string(),
        primary: Some("192.0.2.2".parse().unwrap()),
        tsig_key: Some("two.key".to_string()),
        ..Default::default()
    });
    cfg.zones.push(onetdns_config::ZoneConfig {
        origin: "zone.test".to_string(),
        file: Some(PathBuf::from("zone.test.zone")),
        ..Default::default()
    });
    cfg.xfr_allow = vec!["198.51.100.0/24".parse().unwrap()];
    cfg.update_allow = vec!["203.0.113.0/24".parse().unwrap()];

    let settings = build_authority_settings(&cfg).unwrap();
    let name = |text: &str| onetdns_proto::Name::from_str(text).unwrap();
    let notify = |zone: &str, source: &str| {
        settings
            .notify
            .keys(&name(zone), source.parse().unwrap())
            .map(<[_]>::to_vec)
    };
    assert_eq!(notify("SEC.test", "192.0.2.1"), Some(vec![name("one.key")]));
    assert_eq!(notify("sec.test", "192.0.2.9"), None);
    assert_eq!(
        notify("member.test", "192.0.2.2"),
        Some(vec![name("two.key")]),
        "카탈로그 프라이머리는 설정에 없는 구성원 영역도 알릴 수 있습니다"
    );
    assert!(settings
        .xfr_allow
        .contains(&"198.51.100.7".parse().unwrap()));
    assert!(!settings.xfr_allow.contains(&"203.0.113.7".parse().unwrap()));
    assert!(settings
        .update_allow
        .contains(&"203.0.113.7".parse().unwrap()));
    assert!(!settings
        .update_allow
        .contains(&"198.51.100.7".parse().unwrap()));
}

#[test]
fn invalid_policy_rule_cannot_be_skipped_or_broadened() {
    let mut cfg = Config::default();
    cfg.policy.push(onetdns_config::PolicyRule {
        action: "blokc".to_string(),
        ..Default::default()
    });
    assert!(build_policy_engine(&cfg).is_err());

    cfg.policy[0] = onetdns_config::PolicyRule {
        action: "block".to_string(),
        days: vec!["bogus".to_string()],
        start: Some("08:00".to_string()),
        end: Some("09:00".to_string()),
        ..Default::default()
    };
    assert!(build_policy_engine(&cfg).is_err());
}

#[test]
fn invalid_view_record_name_cannot_disappear_silently() {
    let mut cfg = Config::default();
    cfg.views.push(onetdns_config::ViewConfig {
        name: "office".to_string(),
        clients: vec!["192.0.2.0/24".to_string()],
        local_a: vec![("bad..name".to_string(), "192.0.2.1".parse().unwrap())],
        local_aaaa: vec![],
    });
    assert!(build_views(&cfg).is_err());
}

struct AlwaysThrottle;

impl RateLimiter for AlwaysThrottle {
    fn check(&self, _client: &onetdns_core::ClientInfo) -> onetdns_core::RateDecision {
        onetdns_core::RateDecision::Throttle
    }

    fn refund(&self, _client: &onetdns_core::ClientInfo) {}
}

#[test]
fn dynamic_acl_trivial_gate_tracks_hot_reload() {
    let acl = DynamicAccessControl::new(Arc::new(IpAcl::allow_all()));
    let client = onetdns_core::ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };

    assert!(acl.is_trivially_allow());
    assert_eq!(acl.check(&client), onetdns_core::AclDecision::Allow);

    acl.replace(Arc::new(IpAcl::new(vec![], vec![], false)));
    assert!(!acl.is_trivially_allow());
    assert_eq!(acl.check(&client), onetdns_core::AclDecision::Deny);

    acl.replace(Arc::new(IpAcl::allow_all()));
    assert!(acl.is_trivially_allow());
    assert_eq!(acl.check(&client), onetdns_core::AclDecision::Allow);
}

#[test]
/// The default allow list holds only private ranges, so a client with a public address matches
/// no rule. When the config says to drop such clients, the address-only check transports use
/// must drop them too.
fn runtime_access_control_carries_the_unlisted_policy() {
    use onetdns_core::{AclDecision, DropReason};
    let client = onetdns_core::ClientInfo {
        source_ip: "203.0.113.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };
    let mut cfg = Config::default();
    let refusing = runtime_access_control(&cfg);
    assert_eq!(
        refusing.check(&client),
        AclDecision::Deny,
        "대조군이 무효입니다: 기본값은 거부여야 합니다"
    );
    assert_eq!(refusing.drops(client.source_ip), None);

    cfg.acl_unlisted = AclUnlisted::Drop;
    let dropping = runtime_access_control(&cfg);
    assert_eq!(
        dropping.check(&client),
        AclDecision::Drop(DropReason::Unlisted)
    );
    assert_eq!(dropping.drops(client.source_ip), Some(DropReason::Unlisted));
    assert_eq!(
        dropping.drops("192.168.1.10".parse().unwrap()),
        None,
        "허용 목록의 주소를 버렸습니다"
    );
}

#[test]
fn dynamic_rate_limiter_tracks_empty_hot_reload() {
    let limiter = DynamicRateLimiter::new(vec![]);
    let client = onetdns_core::ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };

    assert_eq!(limiter.layer_count(), 0);
    assert!(!limiter.is_active());
    assert_eq!(limiter.check(&client), onetdns_core::RateDecision::Permit);

    limiter.replace(vec![Arc::new(AlwaysThrottle)]);
    assert_eq!(limiter.layer_count(), 1);
    assert!(limiter.is_active());
    assert_eq!(limiter.check(&client), onetdns_core::RateDecision::Throttle);

    limiter.replace(vec![]);
    assert_eq!(limiter.layer_count(), 0);
    assert!(!limiter.is_active());
    assert_eq!(limiter.check(&client), onetdns_core::RateDecision::Permit);
}

#[test]
/// The subnet limiter comes first, so a client over its own limit would otherwise spend the
/// subnet's budget on every throttled query and throttle its neighbors.
fn a_client_over_its_own_limit_leaves_its_subnet_budget() {
    use onetdns_core::RateDecision::{Permit, Throttle};
    let mut cfg = Config::default();
    cfg.subnet_rrl_per_sec = 1;
    cfg.subnet_rrl_burst = 3;
    cfg.rate_limit_per_sec = 1;
    cfg.rate_limit_burst = 1;
    let limiter = DynamicRateLimiter::new(runtime_rate_limiters(&cfg));
    let client = |host: u8| onetdns_core::ClientInfo {
        source_ip: std::net::IpAddr::from([192, 0, 2, host]),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };

    assert_eq!(limiter.check(&client(1)), Permit);
    for _ in 0..5 {
        assert_eq!(limiter.check(&client(1)), Throttle);
    }
    assert_eq!(
        limiter.check(&client(2)),
        Permit,
        "막힌 질의는 같은 /24 의 몫을 쓰지 않아야 합니다"
    );
    assert_eq!(limiter.check(&client(3)), Permit);
    assert_eq!(
        limiter.check(&client(4)),
        Throttle,
        "대조군이 무효입니다: /24 의 몫 3 을 다 쓰면 막아야 합니다"
    );
}

#[test]
fn stable_resource_ids_do_not_depend_on_array_position() {
    let a1 = stable_resource_id("upstream", "https://dns.example/dns-query");
    let a2 = stable_resource_id("upstream", "https://dns.example/dns-query");
    let b = stable_resource_id("upstream", "1.1.1.1");
    assert_eq!(a1, a2);
    assert_ne!(a1, b);
    assert!(a1.starts_with("upstream-"));
}

#[test]
/// A policy plugin that failed to load does not let queries through.
fn closed_wasm_policy_rejects_load_failures() {
    let dir = ScratchDir::new();
    let missing = dir.join("missing-policy.wasm");
    let mut config = Config {
        wasm_policy: Some(missing),
        wasm_fail_mode: "closed-refuse".to_string(),
        ..Config::default()
    };
    assert!(build_policy_engine(&config).is_err());

    config.wasm_fail_mode = "open".to_string();
    let engine = build_policy_engine(&config).expect("open 모드는 로드 실패를 허용");
    assert!(engine.is_empty());
}

#[test]
fn per_plugin_fail_mode_overrides_global() {
    let dir = ScratchDir::new();
    let missing = dir.join("missing-plugin.wasm");
    let mut config = Config {
        wasm_fail_mode: "closed-refuse".to_string(),
        ..Config::default()
    };
    config.wasm_plugins = vec![onetdns_config::WasmPluginConfig {
        path: missing,
        name: None,
        fail_mode: Some("open".to_string()),
    }];
    build_policy_engine(&config).expect("항목별 open이 전역 closed보다 우선");

    config.wasm_plugins[0].fail_mode = None;
    assert!(
        build_policy_engine(&config).is_err(),
        "항목별 미지정 시 전역 closed 적용"
    );
}

#[test]
/// Missing one would leave the dashboard or the file empty for that config; counting too
/// broadly would make headless deployments pay for statistics nobody reads.
fn telemetry_is_collected_only_where_something_reads_it() {
    let mut cfg = Config::default();
    cfg.control_listen = None;
    cfg.stats_file = None;
    assert!(
        !telemetry_consumed(&cfg, None),
        "볼 곳이 하나도 없는데 모으기로 했습니다"
    );

    cfg.control_listen = Some("127.0.0.1:8553".parse().unwrap());
    assert!(
        telemetry_consumed(&cfg, None),
        "관리 수신 주소가 있으면 모아야 합니다"
    );
    cfg.control_listen = None;
    cfg.control_listen_https = Some("127.0.0.1:8554".parse().unwrap());
    assert!(
        telemetry_consumed(&cfg, None),
        "HTTPS 관리 수신 주소만 있어도 모아야 합니다"
    );
    cfg.control_listen_https = None;

    cfg.stats_file = Some(PathBuf::from("/var/lib/onetdns/stats.json"));
    assert!(
        telemetry_consumed(&cfg, None),
        "통계 저장 파일이 있으면 모아야 합니다"
    );
    cfg.stats_file = None;

    let config = Path::new("/etc/onetdns/OnetDNS.toml");
    assert!(
        telemetry_consumed(&cfg, Some(config)),
        "설정 파일 옆의 질의 로그 폴더를 세지 않았습니다"
    );
    cfg.querylog = false;
    assert!(
        !telemetry_consumed(&cfg, Some(config)),
        "질의 로그가 꺼져 있는데 폴더 때문에 모으기로 했습니다"
    );
    cfg.querylog = true;
    cfg.querylog_dir = Some(PathBuf::new());
    assert!(
        !telemetry_consumed(&cfg, Some(config)),
        "질의 로그 폴더를 껐는데 모으기로 했습니다"
    );
}

#[test]
fn ipset_domains_keep_the_wire_lane_and_hand_over_only_their_names() {
    let mut cfg = Config::default();
    cfg.cache_enabled = true;
    cfg.cache_size = 1000;
    cfg.min_ttl = 0;
    cfg.ipset_name_v4 = Some("onetdns-v4".to_string());
    cfg.ipset_domains = vec!["video.example".to_string()];
    let facts = LaneFacts {
        views_present: false,
        policy_present: false,
    };
    assert!(
        evaluate_lane_gates(&cfg, &facts).wire,
        "ipset 도메인을 설정해도 다른 이름은 wire 빠른 경로를 써야 합니다"
    );
    let names = build_native_features(&cfg, None).unwrap().ipset_names;
    assert_eq!(
        names.is_some(),
        cfg!(target_os = "linux"),
        "ipset 계층은 리눅스에서만 만들어집니다"
    );
    if let Some(names) = names {
        let wire = |name: &str| {
            onetdns_proto::Name::from_str(name)
                .unwrap()
                .as_uncompressed_wire()
                .to_vec()
        };
        assert!(names.covers(&wire("cdn.video.example")));
        assert!(!names.covers(&wire("video.example.org")));
    }
}

#[test]
fn a_local_domain_keeps_the_wire_lane_and_hands_over_only_lease_names() {
    let mut cfg = Config::default();
    cfg.cache_enabled = true;
    cfg.cache_size = 1000;
    cfg.min_ttl = 0;
    cfg.dhcp_enable = true;
    cfg.dhcp_server_ip = Some("192.168.1.1".to_string());
    cfg.dhcp_range_start = Some("192.168.1.100".to_string());
    cfg.dhcp_range_end = Some("192.168.1.200".to_string());
    cfg.dhcp_local_domain = "lan".to_string();
    let facts = LaneFacts {
        views_present: false,
        policy_present: false,
    };
    assert!(
        evaluate_lane_gates(&cfg, &facts).wire,
        "로컬 도메인을 켜도 다른 이름은 wire 빠른 경로를 써야 합니다"
    );
    let wire = |name: &str| {
        onetdns_proto::Name::from_str(name)
            .unwrap()
            .as_uncompressed_wire()
            .to_vec()
    };
    let scope = build_native_features(&cfg, None)
        .unwrap()
        .lease_names
        .expect("DHCP 이름 계층이 있으면 빠른 경로가 그 이름을 넘겨야 합니다");
    assert!(scope.takes(&wire("printer.lan"), 1));
    assert!(!scope.takes(&wire("printer.example"), 1));

    cfg.dhcp_enable = false;
    assert!(
        build_native_features(&cfg, None)
            .unwrap()
            .lease_names
            .is_none(),
        "DHCP를 끄면 임대 계층이 없으므로 넘길 이름도 없습니다"
    );
}

#[test]
/// Fast paths answer on the assumption of the config they were built with. Accepting a setting
/// that breaks that assumption hot while the lane stays open would keep serving old answers
/// after the cache is turned off, or answer as if an enabled feature were absent.
///
/// A failure here means the setting must leave the hot-reload list or join the lane conditions.
#[expect(clippy::too_many_lines)]
fn hot_settings_that_break_a_lane_close_that_lane() {
    let facts = LaneFacts {
        views_present: false,
        policy_present: false,
    };
    let base = {
        let mut cfg = Config::default();
        cfg.cache_enabled = true;
        cfg.cache_size = 1000;
        cfg.min_ttl = 0;
        cfg.dhcp_local_domain = String::new();
        cfg
    };
    assert!(
        evaluate_lane_gates(&base, &facts).wire,
        "기본 설정에서 빠른 경로가 열려 있어야 이 테스트가 뜻을 가집니다"
    );

    let breakers: Vec<(&str, fn(&mut Config))> = vec![
        ("cache_enabled", |c| c.cache_enabled = false),
        ("cache_size", |c| c.cache_size = 0),
        ("min_ttl", |c| c.min_ttl = 60),
        ("prefetch", |c| c.prefetch = true),
        ("ecs_mode", |c| c.ecs_mode = EcsMode::Strip),
        ("dns64_prefix", |c| {
            c.dns64_prefix = Some("64:ff9b::/96".to_string())
        }),
        ("rrset_roundrobin", |c| c.rrset_roundrobin = true),
        ("name_ratelimit_per_sec", |c| c.name_ratelimit_per_sec = 10),
        ("block_aaaa", |c| c.block_aaaa = true),
        ("domain_needed", |c| c.domain_needed = true),
        ("bogus_priv", |c| c.bogus_priv = true),
        ("empty_zones", |c| c.empty_zones = true),
        ("edns_padding_block", |c| c.edns_padding_block = 128),
        ("cookies", |c| c.cookies = CookieMode::Strict),
        ("dnstap_file", |c| {
            c.dnstap_file = Some(std::path::PathBuf::from("dnstap.log"))
        }),
        ("acme_directory_url", |c| {
            c.acme_directory_url = Some("https://acme.test/dir".to_string())
        }),
        ("dynamic_records", |c| {
            c.dynamic_records.push(onetdns_config::DynamicRecord {
                name: "www.example.test".to_string(),
                ..Default::default()
            })
        }),
        ("secondary", |c| {
            c.secondary.push(onetdns_config::SecondaryZone {
                origin: "slave.test".to_string(),
                ..Default::default()
            })
        }),
        ("catalog", |c| {
            c.catalog.push(onetdns_config::SecondaryZone {
                origin: "catalog.test".to_string(),
                ..Default::default()
            })
        }),
        ("clients", |c| {
            c.clients.push(onetdns_config::ClientConfig {
                name: "kid".to_string(),
                upstreams: vec!["9.9.9.9".parse().unwrap()],
                ..Default::default()
            })
        }),
    ];
    for (key, break_it) in breakers {
        assert!(
            keys::is_hot(key),
            "{key}가 무중단 목록에서 빠졌습니다. 테스트를 함께 고치십시오"
        );
        let mut cfg = base.clone();
        break_it(&mut cfg);
        assert!(
            !evaluate_lane_gates(&cfg, &facts).wire,
            "{key}를 무중단으로 켜면 wire 빠른 경로가 닫혀야 합니다"
        );
    }

    for (key, break_it) in [
        (
            "cachedb_redis_host",
            (|c: &mut Config| c.cachedb_redis_host = Some("127.0.0.1".to_string()))
                as fn(&mut Config),
        ),
        ("serve_stale_secs", |c: &mut Config| c.serve_stale_secs = 60),
        ("aggressive_nsec", |c: &mut Config| c.aggressive_nsec = true),
        ("harden_below_nxdomain", |c: &mut Config| {
            c.harden_below_nxdomain = true
        }),
        ("stub_zones", |c: &mut Config| {
            c.stub_zones.push(onetdns_config::StubZone {
                suffix: "corp.test".to_string(),
                servers: vec!["10.0.0.1".to_string()],
            })
        }),
        ("backend", |c: &mut Config| c.backend = BackendKind::Split),
        ("fallback_upstreams", |c: &mut Config| {
            c.fallback_upstreams = vec!["9.9.9.9".to_string()]
        }),
        ("dnssec", |c: &mut Config| {
            c.backend = BackendKind::Forward;
            c.dnssec = true;
        }),
        ("rebind_protection", |c: &mut Config| {
            c.rebind_protection = true
        }),
        ("bogus_nxdomain", |c: &mut Config| {
            c.bogus_nxdomain = vec!["192.0.2.1/32".parse().unwrap()]
        }),
        ("recurse_deny_answers", |c: &mut Config| {
            c.recurse_deny_answers = vec!["192.0.2.1/32".parse().unwrap()]
        }),
        ("recurse_opportunistic_encryption", |c: &mut Config| {
            c.recurse_opportunistic_encryption = true
        }),
    ] {
        assert!(
            keys::is_hot(key),
            "{key}가 무중단 목록에서 빠졌습니다. 테스트를 함께 고치십시오"
        );
        let mut cfg = base.clone();
        cfg.backend = BackendKind::Recurse;
        break_it(&mut cfg);
        assert!(
            !evaluate_lane_gates(&cfg, &facts).reactor,
            "{key}를 무중단으로 켜면 리액터 레인이 닫혀야 합니다"
        );
    }
}

#[test]
fn default_native_features_enable_lenient_cookies() {
    let features = build_native_features(&Config::default(), None).unwrap();

    assert!(
        features.cookies.keeper.is_some(),
        "기본 서버 쿠키 비밀 생성"
    );
    assert!(
        !features.cookies.strict,
        "기본값은 쿠키 없는 클라이언트를 거부하지 않음"
    );
}

/// For a fixed client cookie, address, and time.
fn server_cookie(features: &native::NativeFeatures) -> Vec<u8> {
    features
        .cookies
        .keeper
        .as_ref()
        .expect("쿠키 비밀이 없습니다")
        .server_cookie_at(
            &[1, 2, 3, 4, 5, 6, 7, 8],
            "192.0.2.53".parse().unwrap(),
            1_800_000_000,
        )
        .to_vec()
}

#[test]
/// A random secret a node used before Raft was on must also switch to the shared root the
/// moment Raft turns on; otherwise nodes would issue different server cookies, and a client
/// moving to another node would fail the cookie check.
fn raft_nodes_share_cookie_keys_and_secret_reload_rotates_them() {
    let first_cfg = Config {
        cluster_raft: true,
        cluster_node_id: 1,
        cluster_raft_secret: "shared-cluster-secret-at-least-32-bytes".into(),
        ..Config::default()
    };
    let mut second_cfg = first_cfg.clone();
    second_cfg.cluster_node_id = 2;
    let build = |cfg: &Config| build_native_features(cfg, None).unwrap();

    let first = build(&first_cfg);
    let second = build(&second_cfg);
    assert_eq!(
        server_cookie(&first),
        server_cookie(&second),
        "노드 ID가 달라도 같은 클러스터 비밀이면 서버 쿠키가 같아야 합니다"
    );

    let mut rotated_cfg = first_cfg.clone();
    rotated_cfg.cluster_raft_secret = "replacement-cluster-secret-at-least-32".into();
    let rotated = build_native_features(&rotated_cfg, Some((&first_cfg, &first))).unwrap();
    assert_ne!(
        server_cookie(&first),
        server_cookie(&rotated),
        "클러스터 비밀을 바꿨는데 이전 쿠키 루트가 남았습니다"
    );
    assert_eq!(
        server_cookie(&rotated),
        server_cookie(&build(&rotated_cfg)),
        "비밀을 바꾼 노드와 새 비밀로 시작한 노드의 서버 쿠키가 달라야 할 이유가 없습니다"
    );

    let standalone_cfg = Config {
        cluster_raft: false,
        ..first_cfg.clone()
    };
    let standalone = build(&standalone_cfg);
    let joined = build_native_features(&first_cfg, Some((&standalone_cfg, &standalone))).unwrap();
    assert_eq!(
        server_cookie(&joined),
        server_cookie(&first),
        "Raft를 켰는데 노드의 무작위 쿠키 비밀이 남았습니다"
    );
}

#[test]
/// A new secret would invalidate every server cookie clients hold, and strict mode would refuse
/// those clients. Changing only the mode, or writing a secret while Raft is off, also leaves
/// the inputs unchanged.
fn cookie_secret_survives_reloads_that_keep_its_root() {
    let running_cfg = Config::default();
    let running = build_native_features(&running_cfg, None).unwrap();
    let keeper = |features: &native::NativeFeatures| {
        features
            .cookies
            .keeper
            .clone()
            .expect("쿠키 비밀이 없습니다")
    };

    let unrelated = Config {
        minimal_responses: !running_cfg.minimal_responses,
        ..running_cfg.clone()
    };
    let strict = Config {
        cookies: CookieMode::Strict,
        ..running_cfg.clone()
    };
    let staged_secret = Config {
        cluster_raft: false,
        cluster_raft_secret: "staged-cluster-secret-at-least-32-bytes".into(),
        ..running_cfg.clone()
    };
    for (case, next) in [
        ("다른 키만 바꾼 경우", &unrelated),
        ("엄격 모드로 바꾼 경우", &strict),
        ("Raft를 끈 채 비밀만 적은 경우", &staged_secret),
    ] {
        let reloaded = build_native_features(next, Some((&running_cfg, &running))).unwrap();
        assert!(
            Arc::ptr_eq(&keeper(&running), &keeper(&reloaded)),
            "{case}에 쿠키 비밀을 새로 만들었습니다"
        );
        assert_eq!(reloaded.cookies.strict, next.cookies.is_strict(), "{case}");
    }

    let disabled = Config {
        cookies: CookieMode::Off,
        ..running_cfg.clone()
    };
    assert!(
        build_native_features(&disabled, Some((&running_cfg, &running)))
            .unwrap()
            .cookies
            .keeper
            .is_none(),
        "쿠키를 껐는데 비밀이 남았습니다"
    );
}

#[test]
/// Forwarding adds none of the layers only recursion adds, so their keys leave its reactor lane
/// open; validating forwarded answers is a layer the lane would skip, so it closes the lane.
fn the_reactor_lane_closes_only_for_layers_the_backend_adds() {
    if !cfg!(unix) {
        return;
    }
    let facts = LaneFacts {
        views_present: false,
        policy_present: false,
    };
    let forwarding = Config {
        backend: BackendKind::Forward,
        cache_enabled: true,
        cache_size: 1000,
        min_ttl: 0,
        ..Config::default()
    };
    let open = |cfg: &Config| evaluate_lane_gates(cfg, &facts).reactor;
    assert!(
        open(&forwarding),
        "forward 백엔드도 리액터 레인을 열어야 합니다"
    );
    for (key, recursion_only) in [
        (
            "harden_below_nxdomain",
            (|c: &mut Config| c.harden_below_nxdomain = true) as fn(&mut Config),
        ),
        ("aggressive_nsec", |c: &mut Config| c.aggressive_nsec = true),
        ("recurse_opportunistic_encryption", |c: &mut Config| {
            c.recurse_opportunistic_encryption = true
        }),
    ] {
        let mut cfg = forwarding.clone();
        recursion_only(&mut cfg);
        assert!(
            open(&cfg),
            "{key}는 재귀에만 계층을 더하므로 forward 레인을 닫지 않아야 합니다"
        );
    }
    let validating = Config {
        dnssec: true,
        ..forwarding.clone()
    };
    assert!(
        !open(&validating),
        "forward 답을 검증하는 계층을 레인이 건너뛰면 안 됩니다"
    );
    assert!(
        open(&Config {
            backend: BackendKind::Recurse,
            ..validating
        }),
        "재귀는 recursor 안에서 검증하므로 레인을 닫지 않아야 합니다"
    );
}

#[test]
/// DDR intercepts one special name only, so the other cache-hit and cold-miss lanes stay open.
fn ddr_keeps_general_udp_lanes_open() {
    let mut cfg = Config {
        backend: BackendKind::Recurse,
        cache_enabled: true,
        cache_size: 1_000,
        min_ttl: 0,
        ddr_name: "dns.example".to_string(),
        ..Config::default()
    };
    cfg.acme_directory_url = None;
    let gates = evaluate_lane_gates(
        &cfg,
        &LaneFacts {
            views_present: false,
            policy_present: false,
        },
    );
    assert!(gates.wire);
    if cfg!(unix) {
        assert!(gates.reactor);
    }
}

#[test]
/// The authority lane closes only for hot settings that change its answers.
fn hot_settings_that_break_the_authority_lane_close_it() {
    let facts = LaneFacts {
        views_present: false,
        policy_present: false,
    };
    let mut base = Config::default();
    base.zones.push(onetdns_config::ZoneConfig {
        origin: "example.test".to_string(),
        ..Default::default()
    });
    assert_eq!(base.cookies, CookieMode::Lenient);
    assert!(
        evaluate_lane_gates(&base, &facts).authority,
        "lenient 쿠키는 COOKIE 옵션이 붙은 질의만 일반 경로로 보내므로 경로를 닫지 않아야 합니다"
    );

    // The authority lane answers optionless A and AAAA queries from the same zone data as the
    // authority layer. Local-only names are decided below the authority layer, NSID and padding
    // change only answers to queries carrying those options, and ACME challenges change only
    // TXT answers, so none of them alter this lane's answers.
    let keepers: Vec<(&str, fn(&mut Config))> = vec![
        ("acme_directory_url", |c| {
            c.acme_directory_url = Some("https://acme.test/dir".to_string())
        }),
        ("domain_needed", |c| c.domain_needed = true),
        ("bogus_priv", |c| c.bogus_priv = true),
        ("empty_zones", |c| c.empty_zones = true),
        ("edns_padding_block", |c| c.edns_padding_block = 128),
        ("nsid", |c| c.nsid = Some("ns1".to_string())),
    ];
    for (key, set) in keepers {
        let mut cfg = base.clone();
        set(&mut cfg);
        assert!(
            evaluate_lane_gates(&cfg, &facts).authority,
            "{key}는 권한 빠른 경로의 답을 바꾸지 않으므로 경로를 닫지 않아야 합니다"
        );
    }

    let breakers: Vec<(&str, fn(&mut Config))> = vec![
        ("dynamic_records", |c| {
            c.dynamic_records.push(onetdns_config::DynamicRecord {
                name: "www.example.test".to_string(),
                ..Default::default()
            })
        }),
        ("dns64_prefix", |c| {
            c.dns64_prefix = Some("64:ff9b::/96".to_string())
        }),
        ("rebind_protection", |c| c.rebind_protection = true),
        ("cookies", |c| c.cookies = CookieMode::Strict),
        ("block_aaaa", |c| c.block_aaaa = true),
        ("bogus_nxdomain", |c| {
            c.bogus_nxdomain = vec!["192.0.2.1/32".parse().unwrap()]
        }),
        ("rrset_roundrobin", |c| c.rrset_roundrobin = true),
        ("recurse_deny_answers", |c| {
            c.recurse_deny_answers = vec!["192.0.2.1/32".parse().unwrap()]
        }),
        ("dnstap_file", |c| {
            c.dnstap_file = Some(PathBuf::from("dnstap.log"))
        }),
    ];
    for (key, break_it) in breakers {
        assert!(
            keys::is_hot(key),
            "{key}가 무중단 목록에서 빠졌습니다. 테스트를 함께 고치십시오"
        );
        let mut cfg = base.clone();
        break_it(&mut cfg);
        assert!(
            !evaluate_lane_gates(&cfg, &facts).authority,
            "{key}를 무중단으로 켜면 권한 빠른 경로가 닫혀야 합니다"
        );
    }

    for live in [
        LaneFacts {
            views_present: true,
            ..facts
        },
        LaneFacts {
            policy_present: true,
            ..facts
        },
    ] {
        assert!(
            !evaluate_lane_gates(&base, &live).authority,
            "뷰나 정책이 있으면 권한 빠른 경로가 닫혀야 합니다"
        );
    }
}

#[test]
fn configured_dnstap_open_failure_is_not_silently_disabled() {
    let dir = ScratchDir::new();
    let mut config = Config::default();
    config.dnstap_file = Some(dir.to_path_buf());
    assert!(build_dnstap(&config).is_err());
}

#[test]
/// A new stream would add another start frame and interleave the old writer's remaining frames
/// with the new writer's, so readers could not parse the stream.
fn dnstap_reload_on_the_same_file_keeps_one_stream() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap-reload.fstrm");
    let running_cfg = Config {
        dnstap_file: Some(path.clone()),
        ..Config::default()
    };
    let next_cfg = Config {
        dnstap_identity: "renamed".to_string(),
        ..running_cfg.clone()
    };
    let running = build_native_features(&running_cfg, None).unwrap();
    let reloaded = build_native_features(&next_cfg, Some((&running_cfg, &running))).unwrap();
    assert!(
        reloaded.dnstap.is_some(),
        "교체한 설정에서 dnstap이 꺼졌습니다"
    );

    let content = std::fs::read(&path).unwrap();
    drop((running, reloaded));
    let starts = content
        .windows(b"protobuf:dnstap.Dnstap".len())
        .filter(|window| *window == b"protobuf:dnstap.Dnstap")
        .count();
    assert_eq!(starts, 1, "같은 파일에 dnstap 스트림을 하나 더 열었습니다");
}

#[test]
fn config_wasm_fail_modes_parse_in_policy_crate() {
    for mode in ["open", "closed-block", "closed-refuse"] {
        let toml = format!(
            "upstreams = [\"1.1.1.1\"]\nwasm_plugins = [{{ path = \"a.wasm\", fail_mode = \"{mode}\" }}]\n"
        );
        onetdns_config::Config::from_toml_str(&toml)
            .unwrap_or_else(|e| panic!("config가 {mode} 거부: {e:?}"));
        onetdns_policy::FailureMode::parse(mode)
            .unwrap_or_else(|e| panic!("policy가 {mode} 거부: {e}"));
    }
}
