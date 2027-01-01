use super::*;

use std::sync::Arc;

use onetdns_config::{effects, Config, CookieMode};
use onetdns_core::test_scratch::ScratchDir;

#[test]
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
fn query_command_reads_every_registered_type() {
    use onetdns_proto::RecordType;
    assert_eq!(parse_qtype(Some("https")).unwrap(), RecordType::HTTPS);
    assert_eq!(parse_qtype(Some("TYPE52")).unwrap(), RecordType::TLSA);
    assert_eq!(parse_qtype(None).unwrap(), RecordType::A);
    assert!(parse_qtype(Some("NOSUCHTYPE")).is_err());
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

#[test]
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
fn ipset_domains_keep_the_wire_lane_and_hand_over_only_their_names() {
    let mut cfg = Config::default();
    cfg.cache_enabled = true;
    cfg.cache_size = 1000;
    cfg.min_ttl = 0;
    cfg.ipset_name_v4 = Some("onetdns-v4".to_string());
    cfg.ipset_domains = vec!["video.example".to_string()];
    assert!(
        evaluate_lane_gates(&cfg).wire,
        "ipset 도메인을 설정해도 다른 이름은 wire 빠른 경로를 써야 합니다"
    );
    let names = build_native_features(&cfg, None).unwrap().wire.ipset_names;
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
fn a_changed_config_replaces_the_features_it_names() {
    let mut next = Config::default();
    let mut running = build_native_features(&next, None).unwrap();
    running.wire.epoch = 7;
    next.rrset_roundrobin = true;
    next.acl_deny = vec!["192.168.1.0/24".parse().unwrap()];
    let rebuilt = build_native_features(&next, None).unwrap();

    let native = running.reconfigured(&next, &[ApplyGroup::Native], Some(rebuilt), None);
    assert!(native.rrset_roundrobin && !native.wire.lanes.authority && native.wire.lanes.wire);
    assert_eq!(native.wire.epoch, 8);
    assert!(Arc::ptr_eq(&native.chains, &running.chains));
    assert!(Arc::ptr_eq(&native.admission.acl, &running.admission.acl));

    let chains = Some(Chains::default());
    let acl = running.reconfigured(&next, &[ApplyGroup::Acl], None, chains);
    assert!(!acl.rrset_roundrobin && !acl.wire.lanes.authority);
    assert_eq!(acl.wire.epoch, 7);
    assert!(!Arc::ptr_eq(&acl.chains, &running.chains));
    assert!(!Arc::ptr_eq(&acl.admission.acl, &running.admission.acl));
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
    assert!(
        evaluate_lane_gates(&cfg).wire,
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
        .wire
        .lease_names
        .expect("DHCP 이름 계층이 있으면 빠른 경로가 그 이름을 넘겨야 합니다");
    assert!(scope.takes(&wire("printer.lan"), 1));
    assert!(!scope.takes(&wire("printer.example"), 1));

    cfg.dhcp_enable = false;
    assert!(
        build_native_features(&cfg, None)
            .unwrap()
            .wire
            .lease_names
            .is_none(),
        "DHCP를 끄면 임대 계층이 없으므로 넘길 이름도 없습니다"
    );
}

#[test]
fn a_setting_that_no_query_shows_closes_only_its_lane() {
    let open = crate::LaneGates::default();
    let base = Config {
        cache_enabled: true,
        cache_size: 1_000,
        ..Config::default()
    };
    assert_eq!(evaluate_lane_gates(&base), open);

    let without_wire = crate::LaneGates {
        wire: false,
        ..open
    };
    let without_cache = crate::LaneGates {
        cache: false,
        ..open
    };
    let without_zones = crate::LaneGates {
        authority: false,
        ..open
    };
    let closing: [(&str, crate::LaneGates, fn(&mut Config)); 10] = [
        ("cache_enabled", without_cache, |c| c.cache_enabled = false),
        ("cache_size", without_cache, |c| c.cache_size = 0),
        ("name_ratelimit_per_sec", without_cache, |c| {
            c.name_ratelimit_per_sec = 1
        }),
        ("rrset_roundrobin", without_zones, |c| {
            c.rrset_roundrobin = true
        }),
        ("recurse_deny_answers", without_zones, |c| {
            c.recurse_deny_answers = vec!["192.0.2.1/32".parse().unwrap()]
        }),
        ("bogus_nxdomain", without_zones, |c| {
            c.bogus_nxdomain = vec!["192.0.2.1/32".parse().unwrap()]
        }),
        ("rebind_protection", without_zones, |c| {
            c.rebind_protection = true
        }),
        ("policy", without_wire, |c| {
            c.policy.push(Default::default())
        }),
        ("wasm_policy", without_wire, |c| {
            c.wasm_policy = Some("policy.wasm".into())
        }),
        ("wasm_plugins", without_wire, |c| {
            c.wasm_plugins.push(onetdns_config::WasmPluginConfig {
                path: "plugin.wasm".into(),
                name: None,
                fail_mode: None,
            })
        }),
    ];
    for (key, left, set) in closing {
        assert!(effects::is_hot(key), "{key}");
        let mut cfg = base.clone();
        set(&mut cfg);
        assert_eq!(evaluate_lane_gates(&cfg), left, "{key}");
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

fn server_cookie(features: &crate::NativeFeatures) -> Vec<u8> {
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
fn cookie_secret_survives_reloads_that_keep_its_root() {
    let running_cfg = Config::default();
    let running = build_native_features(&running_cfg, None).unwrap();
    let keeper = |features: &crate::NativeFeatures| {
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
fn configured_dnstap_open_failure_is_not_silently_disabled() {
    let dir = ScratchDir::new();
    let mut config = Config::default();
    config.dnstap_file = Some(dir.to_path_buf());
    assert!(build_dnstap(&config).is_err());
}

#[test]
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
