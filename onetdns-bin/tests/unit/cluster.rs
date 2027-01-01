use super::*;

use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::json::Json;
use onetdns_core::test_scratch::ScratchDir;

use crate::apply::HotConfigApply;
use crate::config::edit::{json_to_raft_toml_literal, rewrite_config_kv, MAX_RAFT_VALUE_DEPTH};

fn one<'a>(key: &'a str, value: Json<'a>) -> Vec<Field<'a>> {
    vec![(key.into(), value)]
}

fn agreed(command: &[u8]) -> RaftConfigSnapshot {
    RaftConfigSnapshot::of(&decode_raft_command_patch(command).unwrap()).unwrap()
}

#[test]
fn raft_config_patch_rejects_secret_material() {
    for key in [
        "cluster_raft_secret",
        "cachedb_redis_secret",
        "cachedb_redis_password",
        "upstream_proxy_password",
        "control_token",
        "control_admin_tokens",
        "control_readonly_tokens",
        "tsig_keys",
        "users",
        "zones_etcd_password",
        "zones_postgres",
        "zones_mysql",
    ] {
        let patch = one(key, Json::Str("secret".into()));
        assert!(validate_raft_patch_scope(&patch).is_err(), "{key}");
    }
    let safe = one("cache_size", Json::Num(4096.0));
    assert!(validate_raft_patch_scope(&safe).is_ok());
}

#[test]
fn raft_config_patch_rejects_node_local_identity() {
    for key in [
        "cluster_node_id",
        "cluster_raft_listen",
        "cluster_raft_peers",
        "cluster_raft_node_key",
        "cluster_raft_next_node_key",
    ] {
        let patch = one(key, Json::Str("replacement".into()));
        assert!(validate_raft_patch_scope(&patch).is_err(), "{key}");
    }
}

#[test]
fn raft_config_snapshot_is_compact_typed_and_last_write_wins() {
    let mut state = agreed(br#"{"patch":{"cache_size":1024,"mode":"personal"}}"#);
    let change =
        agreed(br#"{"patch":{"cache_size":4096,"blocklist_urls":["https://example.test/a"]}}"#);
    let expected = state.len_after(&change);
    state.merge(change);

    let encoded = state.encode().unwrap();
    assert_eq!(encoded.len(), expected, "담기 전에 안 길이");
    assert!(encoded.len() < 512, "최신 값만 보유해 로그보다 작아야 함");
    let decoded = decode_raft_config_snapshot(&encoded).unwrap();
    let keys: Vec<_> = decoded.iter().map(|(key, _)| &**key).collect();
    assert_eq!(keys, ["acl_allow", "blocklist_urls", "cache_size", "mode"]);
    assert_eq!(decoded[2].1, Json::Num(4096.0));
    let again = RaftConfigSnapshot::of(&decoded).unwrap();
    assert_eq!(again.encode().unwrap(), encoded, "정렬된 canonical 인코딩");

    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_raft_config_snapshot(&trailing).is_err());
}

#[test]
fn raft_entries_and_snapshots_skip_what_a_later_release_adds() {
    let command = br#"{"patch":{"cache_size":1024}}"#;
    assert_eq!(
        decode_raft_command_patch(br#"{"origin":2,"patch":{"cache_size":1024}}"#).unwrap(),
        decode_raft_command_patch(command).unwrap()
    );
    assert!(
        decode_raft_command_patch(br#"{"zone":{"origin":"a.test"}}"#).is_err(),
        "patch 가 없는 명령은 거부해야 합니다"
    );

    let encoded = agreed(command).encode().unwrap();
    let later = |kind: u64| {
        let mut bytes = encoded.clone();
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&5u32.to_be_bytes());
        bytes.extend_from_slice(b"later");
        bytes
    };
    assert_eq!(
        decode_raft_config_snapshot(&later(7)),
        decode_raft_command_patch(command)
    );
    let refused = decode_raft_config_snapshot(&later(onetdns_cluster::raft::MUST_UNDERSTAND | 7))
        .err()
        .unwrap_or_default();
    assert!(refused.contains("later release"), "{refused}");
}

fn context_holding(state: RaftConfigSnapshot) -> RaftApplyContext {
    RaftApplyContext::new(
        None,
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::default(),
            hot_apply: Arc::new(|_, _| panic!("설정을 적용하면 안 됩니다")),
        },
        state,
    )
}

#[test]
fn an_empty_state_still_snapshots() {
    let empty = RaftConfigSnapshot::default().encode().unwrap();
    let mut machine = ReplicatedConfig {
        context: Arc::new(context_holding(RaftConfigSnapshot::default())),
    };
    machine.install(&empty).unwrap();
    assert!(machine.context.state.lock().unwrap().values.is_empty());
}

#[test]
fn a_change_may_name_every_shared_setting() {
    let dir = ScratchDir::new();
    let (_, context) = applying_to_file(&dir, "");
    let shared = onetdns_config::KEYS.iter().map(|key| key.name);
    let shared = shared.filter(|name| !effects::node_local(name));
    let all: Vec<_> = shared.map(|name| (name.into(), Json::Null)).collect();
    context.after(&raft_command(all)).unwrap();
}

const CLUSTER_FIXTURE: &str = "listen = [\"127.0.0.1:53\"]\ncontrol_listen = \"127.0.0.1:8080\"\nblock_rules = [\"ads.example\"]\ncache_size = 4096\nsafe_browsing = true\n\n[[clients]]\nname = \"kid \\\"room\\\"\"\nids = [\"192.0.2.0/24\"]\nblock = [\"games.example\"]\nsafe_search = true\n\n[[local_zones]]\nname = \"lan\"\nkind = \"static\"\nrecords = [\"nas.lan 192.0.2.10\", \"lan 192.0.2.1\"]\n\n[[rewrites]]\ndomain = \"rw.example\"\nanswer = \"192.0.2.53\"\n";

#[test]
fn cluster_changes_replay_to_identical_values_on_another_node() {
    let changes = cluster_config_changes("", CLUSTER_FIXTURE).unwrap();
    let keys: Vec<&str> = changes.iter().map(|(key, _)| &**key).collect();
    assert_eq!(
        keys,
        [
            "block_rules",
            "cache_size",
            "clients",
            "local_zones",
            "rewrites",
            "safe_browsing"
        ]
    );

    let text = raft_command(changes);
    let patch = decode_raft_command_patch(&text).unwrap();
    let snapshot = RaftConfigSnapshot::of(&patch).unwrap().encode().unwrap();
    assert_eq!(decode_raft_config_snapshot(&snapshot).unwrap(), patch);

    let follower = "listen = [\"127.0.0.1:5353\"]\ncontrol_listen = \"127.0.0.1:9090\"\n";
    let mut replayed = follower.to_string();
    for (key, value) in &patch {
        replayed = rewrite_config_kv(
            &replayed,
            key,
            &json_to_raft_toml_literal(value, 0).unwrap(),
        )
        .unwrap();
    }
    Config::from_toml_str(&replayed).unwrap();
    assert!(cluster_config_changes(CLUSTER_FIXTURE, &replayed)
        .unwrap()
        .is_empty());
    let replayed = onetdns_config::toml::parse(&replayed).unwrap();
    assert_eq!(
        replayed
            .get("listen")
            .and_then(|v| v.as_array())
            .map(|v| v.len()),
        Some(1)
    );
    assert_eq!(
        replayed.get("control_listen").and_then(|v| v.as_str()),
        Some("127.0.0.1:9090")
    );
}

#[test]
fn raft_values_refuse_floats() {
    use onetdns_config::toml::Value;
    assert!(toml_value_to_json(&Value::Float(2.0)).is_err());
    assert!(toml_value_to_json(&Value::Array(vec![Value::Float(0.5)])).is_err());
    assert!(toml_value_to_json(&Value::Int(2)).is_ok());
}

#[test]
fn cluster_changes_carry_removed_keys_as_null() {
    let after = CLUSTER_FIXTURE.replace("safe_browsing = true\n", "");
    let changes = cluster_config_changes(CLUSTER_FIXTURE, &after).unwrap();
    assert_eq!(changes, one("safe_browsing", Json::Null));
    let snapshot = agreed(br#"{"patch":{"safe_browsing":null}}"#).encode();
    assert_eq!(
        decode_raft_config_snapshot(&snapshot.unwrap()).unwrap(),
        one("safe_browsing", Json::Null)
    );
}

#[test]
fn raft_snapshot_rejects_nested_null_and_excessive_depth() {
    let mut out = Vec::new();
    assert!(encode_raft_snapshot_value(&Json::Arr(vec![Json::Null]), &mut out, 0).is_err());
    let mut deep = Json::Bool(true);
    for _ in 0..=MAX_RAFT_VALUE_DEPTH {
        deep = Json::Arr(vec![deep]);
    }
    assert!(encode_raft_snapshot_value(&deep, &mut Vec::new(), 0).is_err());
    assert!(json_to_raft_toml_literal(&deep, 0).is_err());

    let mut bytes = Vec::new();
    for _ in 0..=MAX_RAFT_VALUE_DEPTH {
        bytes.push(5);
        bytes.extend_from_slice(&1u32.to_be_bytes());
    }
    bytes.push(2);
    assert!(decode_raft_snapshot_value(&bytes, &mut 0, 0).is_err());
}

#[test]
fn a_long_array_of_short_values_replicates() {
    let rules = Json::Arr(vec![Json::Str("a".into()); 150_000]);
    let patch = one("block_rules", rules);
    let snapshot = agreed(&raft_command(patch.clone())).encode().unwrap();
    assert_eq!(decode_raft_config_snapshot(&snapshot).unwrap(), patch);
}

#[test]
fn only_shared_setting_names_replicate() {
    let dir = ScratchDir::new();
    let (_, context) = applying_to_file(&dir, "blocked_response_ttl = 10\n");
    let listen = Json::Arr(vec![Json::Str("127.0.0.1:5353".into())]);
    for key in ["cache_size = 1\nlisten", "Cache_Size", "no_such_setting"] {
        let patch = one(key, listen.clone());
        let snapshot = RaftConfigSnapshot::of(&patch).unwrap().encode().unwrap();
        assert!(decode_raft_config_snapshot(&snapshot).is_err(), "{key:?}");
        assert!(context.after(&raft_command(patch)).is_err(), "{key:?}");
    }
}

#[test]
fn a_snapshot_holds_each_setting_once_as_a_toml_value() {
    let snapshot = |settings: &[(&str, f64)]| {
        let mut bytes = RAFT_CONFIG_SNAPSHOT_MAGIC.to_vec();
        bytes.extend_from_slice(&(settings.len() as u32).to_be_bytes());
        for (key, value) in settings {
            bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
            bytes.extend_from_slice(key.as_bytes());
            encode_raft_snapshot_value(&Json::Num(*value), &mut bytes, 0).unwrap();
        }
        bytes
    };
    let mut good = snapshot(&[("cache_size", 1.0), ("blocked_response_ttl", 2.0)]);
    assert!(decode_raft_config_snapshot(&good).is_ok());
    good[0] ^= 1;
    for bad in [
        good,
        snapshot(&[("cache_size", 1.0), ("cache_size", 2.0)]),
        snapshot(&[("cache_size", 1e18)]),
    ] {
        assert!(decode_raft_config_snapshot(&bad).is_err());
    }
}

#[test]
fn snapshot_tables_reject_duplicate_keys() {
    let table = |second: &[u8]| {
        let mut bytes = vec![6];
        bytes.extend_from_slice(&2u32.to_be_bytes());
        for key in [b"k".as_slice(), second] {
            bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
            bytes.extend_from_slice(key);
            bytes.push(2);
        }
        decode_raft_snapshot_value(&bytes, &mut 0, 0).map(drop)
    };
    assert!(table(b"j").is_ok());
    assert!(
        table(b"k").is_err(),
        "같은 키가 두 번 있는 표를 받아들였습니다"
    );
}

#[test]
fn cluster_follower_rejects_only_shared_config_writes() {
    assert!(cluster_follower_must_reject("/v1/block", ""));
    assert!(cluster_follower_must_reject("/v1/clients/tokens", ""));
    assert!(cluster_follower_must_reject(
        "/v1/config/set",
        r#"{"listen":["127.0.0.1:53"],"cache_size":1}"#
    ));
    assert!(!cluster_follower_must_reject(
        "/v1/config/set",
        r#"{"listen":["127.0.0.1:53"]}"#
    ));
    assert!(cluster_follower_must_reject(
        "/v1/config/apply",
        "[[clients]]\nname = \"a\"\n"
    ));
    assert!(!cluster_follower_must_reject(
        "/v1/config/apply",
        "tls_cert = \"a.pem\"\n"
    ));
    assert!(!cluster_follower_must_reject("/v1/cache/flush", ""));
    assert!(!cluster_follower_must_reject(
        "/v1/filter/subscriptions/refresh",
        ""
    ));
}

#[test]
fn cluster_status_shows_the_node_public_key_and_peer_entry() {
    // RFC 8032 test vectors 1 and 2: seeds and public keys.
    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const KEY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const NEXT_SEED: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    const NEXT_KEY: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    let mut config = Config::default();
    config.cluster_node_id = 2;
    config.cluster_raft_listen = Some("10.0.0.2:7100".into());
    config.cluster_raft_node_key = SEED.into();
    let identity = |config: &Config| {
        let status = with_raft_identity(&standalone_cluster_status_json("forward", 1), config);
        let json = onetdns_core::json::parse(&status).unwrap();
        assert!(json.get("self").is_some());
        let field = |name| {
            json.get("identity")
                .and_then(|identity| identity.get(name))
                .and_then(|value| value.as_str().map(str::to_owned))
        };
        (field("public_key"), field("peer_entry"))
    };
    let shown = |key: &str| (Some(key.to_owned()), Some(format!("2@10.0.0.2:7100#{key}")));
    assert_eq!(identity(&config), shown(KEY));
    config.cluster_raft_next_node_key = NEXT_SEED.into();
    assert_eq!(identity(&config), shown(NEXT_KEY), "다른 노드가 옮겨 갈 키");
    config.cluster_raft_node_key = NEXT_SEED.into();
    assert_eq!(identity(&config), shown(NEXT_KEY), "다음 키로 옮긴 노드");

    config.cluster_raft_node_key = "not-hex".into();
    let status = with_raft_identity(&standalone_cluster_status_json("forward", 1), &config);
    let json = onetdns_core::json::parse(&status).unwrap();
    assert_eq!(
        json.get("identity").and_then(|v| v.get("public_key")),
        Some(&onetdns_core::json::Json::Null)
    );
}

#[test]
fn node_numbers_past_what_a_double_holds_are_shown_exactly() {
    let mut config = Config::default();
    config.cluster_node_id = 9_007_199_254_740_993;
    let status = with_raft_identity("{\"self\":{\"id\":9007199254740993}}", &config);
    assert!(
        status.contains("{\"id\":9007199254740993}"),
        "노드 번호를 반올림했습니다: {status}"
    );
    assert!(status.contains("\"node_id\":9007199254740993,"), "{status}");
    onetdns_core::json::parse(&status).unwrap();
    assert!(with_raft_identity("{}", &config).starts_with("{\"identity\":"));
}

#[test]
fn cluster_proposal_needs_a_patch_object_with_entries() {
    let patch =
        decode_raft_command_patch(br#" { "patch" : { "cache_size" : 4.096e3 } } "#).unwrap();
    assert_eq!(raft_command(patch), br#"{"patch":{"cache_size":4096}}"#);
    for invalid in [
        r#"{"cache_size":4096}"#,
        r#"{"patch":{}}"#,
        r#"{"patch":[]}"#,
        r#"{"patch":{"cache_size":1,"cache_size":2}}"#,
        r#"{"patch":{"no_such_setting":1}}"#,
        "[]",
    ] {
        let refused = decode_raft_command_patch(invalid.as_bytes());
        assert!(refused.is_err(), "{invalid}");
    }
}

#[test]
fn raft_config_patch_uses_hot_apply_without_restart() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-hot.toml");
    std::fs::write(&file_path, "blocked_response_ttl = 10\n").unwrap();
    let path = Some(file_path.clone());
    let previous = Arc::new(Mutex::new(None));
    let applied = Arc::new(Mutex::new(None));
    let reload = Arc::<Signal>::default();
    let hot_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called = hot_called.clone();
    let hot_apply: HotConfigApply = Arc::new(move |next, changed| {
        assert_eq!(next.blocked_response_ttl, 11);
        assert_eq!(changed, ["blocked_response_ttl"]);
        called.store(true, std::sync::atomic::Ordering::Release);
        Ok((true, changed.to_vec()))
    });

    let context = RaftApplyContext::new(
        path,
        previous,
        applied.clone(),
        RaftGenerationApply {
            reload: reload.clone(),
            hot_apply,
        },
        RaftConfigSnapshot::default(),
    );
    context
        .apply_command(br#"{"patch":{"blocked_response_ttl":11}}"#)
        .unwrap();

    assert!(hot_called.load(std::sync::atomic::Ordering::Acquire));
    assert!(!reload.is_raised());
    assert_eq!(
        applied.lock().unwrap().as_deref(),
        Some("blocked_response_ttl = 11\n")
    );
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "blocked_response_ttl = 11\n"
    );
}

#[test]
fn a_committed_change_this_node_cannot_run_is_saved() {
    let dir = ScratchDir::new();
    let name = format!("{}-{}", std::process::id(), onetdns_core::unix_now());
    let file_path = dir.join(format!("raft-unrunnable-{name}.toml"));
    let anchor = dir.join(format!("raft-no-anchor-{name}.txt"));
    let original = format!("dnssec_anchor_file = '{}'\n", anchor.display());
    std::fs::write(&file_path, &original).unwrap();
    let applied = Arc::new(Mutex::new(None));
    let reload = Arc::<Signal>::default();
    let context = RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        applied.clone(),
        RaftGenerationApply {
            reload: reload.clone(),
            hot_apply: Arc::new(|_, _| Err("could not build the new chain".to_string())),
        },
        RaftConfigSnapshot::default(),
    );

    let result = context.apply_command(br#"{"patch":{"blocked_response_ttl":11}}"#);
    let text = std::fs::read_to_string(&file_path).unwrap();
    assert!(
        result.is_ok(),
        "실행하지 못하는 항목도 받아들여야 합니다: {result:?}"
    );
    assert_eq!(
        text,
        format!("{original}blocked_response_ttl = 11\n"),
        "합의한 값을 파일에 저장해야 합니다"
    );
    assert!(context
        .state
        .lock()
        .unwrap()
        .values
        .contains_key("blocked_response_ttl"));
    assert!(
        applied.lock().unwrap().is_none(),
        "실행하지 못한 설정을 실행 중인 설정으로 기록했습니다"
    );
    assert!(!reload.is_raised());
}

#[test]
fn a_committed_change_that_does_not_fit_this_node_is_saved() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-misfit.toml");
    std::fs::write(&file_path, "listen = [\"127.0.0.1:53\"]\n").unwrap();
    let applied = Arc::new(Mutex::new(None));
    let context = RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        applied.clone(),
        RaftGenerationApply {
            reload: Arc::default(),
            hot_apply: Arc::new(|_, _| panic!("검증하지 못한 설정을 실행했습니다")),
        },
        RaftConfigSnapshot::default(),
    );

    let result = context.apply_command(br#"{"patch":{"upstreams":["127.0.0.1"]}}"#);
    let text = std::fs::read_to_string(&file_path).unwrap();
    assert!(
        result.is_ok(),
        "맞지 않는 항목도 받아들여야 합니다: {result:?}"
    );
    assert!(Config::from_toml_str(&text).is_err());
    assert_eq!(
        Config::from_toml_str_unvalidated(&text).unwrap().upstreams,
        [std::net::IpAddr::from([127, 0, 0, 1])],
        "합의한 값을 파일에 저장해야 합니다: {text}"
    );
    assert!(context
        .state
        .lock()
        .unwrap()
        .values
        .contains_key("upstreams"));
    assert!(applied.lock().unwrap().is_none());
}

#[test]
fn a_revert_this_node_cannot_run_is_saved_and_reported() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-revert-unrunnable.toml");
    std::fs::write(&file_path, "blocked_response_ttl = 20\n").unwrap();
    let context = RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::default(),
            hot_apply: Arc::new(|_, _| Err("the listener is gone".to_string())),
        },
        RaftConfigSnapshot::default(),
    );

    let result = context.revert_request("blocked_response_ttl = 10\n", None, None);
    let text = std::fs::read_to_string(&file_path).unwrap();
    let error = result.expect_err("실행하지 못한 되돌림을 알려야 합니다");
    assert!(error.contains("keeps serving here"), "{error}");
    assert_eq!(text, "blocked_response_ttl = 10\n");
}

#[test]
fn a_request_the_last_run_left_pending_is_reverted() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-pending.toml");
    let request = "blocked_response_ttl = 20\ncache_size = 512\n";
    std::fs::write(&file_path, request).unwrap();
    let context = RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::default(),
            hot_apply: Arc::new(|_, _| panic!("a start applies nothing")),
        },
        agreed(br#"{"patch":{"cache_size":256}}"#),
    );
    let record = RequestRecord::path(&file_path);

    drop(RequestRecord::record(&file_path, "blocked_response_ttl = 10\n").unwrap());
    assert!(
        !record.try_exists().unwrap(),
        "끝난 요청의 기록이 남았습니다"
    );
    RequestRecord::record(&file_path, "blocked_response_ttl = 10\n")
        .unwrap()
        .keep();
    context.revert_pending().unwrap();
    let text = Config::from_toml_str(&std::fs::read_to_string(&file_path).unwrap()).unwrap();
    assert_eq!(
        (text.blocked_response_ttl, text.cache_size),
        (10, 256),
        "지난 실행이 끝내지 못한 요청이 파일에 남았습니다"
    );
    assert!(!record.try_exists().unwrap());
    context.revert_pending().unwrap();
}

#[test]
fn an_entry_that_would_not_apply_here_is_refused_before_it_is_proposed() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-check.toml");
    std::fs::write(&file_path, "blocked_response_ttl = 10\n").unwrap();
    let hot_apply: HotConfigApply = Arc::new(|_, _| panic!("a check applies nothing"));
    let context = |path| {
        RaftApplyContext::new(
            path,
            Arc::new(Mutex::new(None)),
            Arc::new(Mutex::new(None)),
            RaftGenerationApply {
                reload: Arc::default(),
                hot_apply: hot_apply.clone(),
            },
            agreed(br#"{"patch":{"cache_size":256,"safe_browsing":true}}"#),
        )
    };
    let with_file = context(Some(file_path.clone()));

    let change = br#"{"patch":{"blocked_response_ttl":11,"cache_size":2}}"#;
    let (config, snapshot_bytes) = with_file.after(change).unwrap();
    assert_eq!((config.blocked_response_ttl, config.cache_size), (11, 2));
    let whole = br#"{"patch":{"blocked_response_ttl":11,"cache_size":2,"safe_browsing":true}}"#;
    assert_eq!(snapshot_bytes, agreed(whole).encode().unwrap().len());
    with_file
        .after(br#"{"patch":{"blocked_response_ttl":null}}"#)
        .unwrap();
    for refused in [
        r#"{"patch":{"blocked_response_ttl":"11"}}"#,
        r#"{"patch":{"version":1}}"#,
        r#"{"patch":{"block_rules":[1]}}"#,
        r#"{"patch":{"no_such_setting":1}}"#,
    ] {
        assert!(with_file.after(refused.as_bytes()).is_err(), "{refused}");
    }
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "blocked_response_ttl = 10\n"
    );
    assert!(context(None).after(change).is_err());
}

#[test]
fn raft_generation_switch_cannot_lose_a_concurrent_restart_change() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-generation.toml");
    const INITIAL: &str = "cache_size = 4096\n";
    std::fs::write(&file_path, INITIAL).unwrap();
    let old_reload = Arc::<Signal>::default();
    let new_reload = Arc::<Signal>::default();
    let restart_apply: HotConfigApply = Arc::new(|_, changed| Ok((false, changed.to_vec())));
    let context = Arc::new(RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: old_reload,
            hot_apply: restart_apply.clone(),
        },
        RaftConfigSnapshot::default(),
    ));
    let applier = {
        let context = context.clone();
        std::thread::spawn(move || context.apply_command(br#"{"patch":{"cache_size":8192}}"#))
    };

    context
        .install_generation(
            Some(INITIAL),
            RaftGenerationApply {
                reload: new_reload.clone(),
                hot_apply: restart_apply,
            },
        )
        .unwrap();
    applier.join().unwrap().unwrap();

    assert!(
        new_reload.is_raised(),
        "적용이 전환 전이면 파일 차이를 감지하고, 전환 후면 새 콜백을 깨워야 합니다"
    );
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "cache_size = 8192\n"
    );
}

#[test]
fn a_revert_undoes_only_the_request() {
    let dir = ScratchDir::new();
    const BEFORE: &str = "workers = 2\ncache_size = 4096\nblocked_response_ttl = 10\nmin_ttl = 5\n";
    const AFTER: &str = "workers = 4\ncache_size = 4096\nblocked_response_ttl = 20\nmin_ttl = 6\nlist_refresh_secs = 7200\n";
    const OTHER: &str = "max_ttl = 100\n";
    let file_path = dir.join("raft-revert.toml");
    let hot_apply: HotConfigApply = Arc::new(|_, changed| Ok((true, changed.to_vec())));
    for after in [Some(AFTER), None] {
        std::fs::write(&file_path, format!("{AFTER}{OTHER}")).unwrap();
        let previous = Arc::new(Mutex::new(None));
        let context = RaftApplyContext::new(
            Some(file_path.clone()),
            previous.clone(),
            Arc::new(Mutex::new(None)),
            RaftGenerationApply {
                reload: Arc::default(),
                hot_apply: hot_apply.clone(),
            },
            RaftConfigSnapshot::default(),
        );
        context
            .apply_command(br#"{"patch":{"cache_size":8192}}"#)
            .unwrap();
        context
            .apply_command(br#"{"patch":{"blocked_response_ttl":30}}"#)
            .unwrap();

        context.revert_request(BEFORE, after, None).unwrap();
        let text = std::fs::read_to_string(&file_path).unwrap();
        let config = Config::from_toml_str(&text).unwrap();
        assert_eq!(config.cache_size, 8192, "커밋된 값을 지웠습니다: {text}");
        assert_eq!(
            config.blocked_response_ttl, 30,
            "클러스터가 합의한 값으로 돌아가지 않았습니다: {text}"
        );
        assert_eq!(
            config.min_ttl, 5,
            "요청이 바꾼 공유 키가 남았습니다: {text}"
        );
        assert_eq!(
            config.workers, 2,
            "요청이 바꾼 노드 키가 남았습니다: {text}"
        );
        assert!(
            !text.contains("list_refresh_secs"),
            "요청이 더한 키가 남았습니다: {text}"
        );
        if after.is_some() {
            assert_eq!(config.max_ttl, 100, "다른 쓰기를 되돌렸습니다: {text}");
        }
        assert!(previous.lock().unwrap().is_none());
    }
}

#[test]
fn an_apply_waiting_for_the_config_lock_gives_up_when_raft_stops() {
    let dir = ScratchDir::new();
    const INITIAL: &str = "cache_size = 4096\n";
    let (file_path, context) = applying_to_file(&dir, INITIAL);
    let snapshot = agreed(br#"{"patch":{"cache_size":2048}}"#)
        .encode()
        .unwrap();

    let held = config_write_lock().lock();
    let entry = {
        let context = context.clone();
        std::thread::spawn(move || context.apply_command(br#"{"patch":{"cache_size":8192}}"#))
    };
    let install = {
        let mut machine = ReplicatedConfig {
            context: context.clone(),
        };
        std::thread::spawn(move || machine.install(&snapshot))
    };
    std::thread::sleep(Duration::from_millis(100));
    context.stop_waiting();
    let gave_up = within(|| entry.is_finished() && install.is_finished());
    drop(held);

    assert!(gave_up, "Raft 를 멈춘 뒤에도 잠금을 기다렸습니다");
    assert_eq!(entry.join().unwrap(), Err(ApplyError::Stopping));
    assert_eq!(install.join().unwrap(), Err(ApplyError::Stopping));
    assert_eq!(std::fs::read_to_string(&file_path).unwrap(), INITIAL);
    assert!(context.state.lock().unwrap().values.is_empty());
}

#[test]
fn a_node_stops_under_the_config_lock_while_an_entry_waits_for_it() {
    let dir = ScratchDir::new();
    const INITIAL: &str = "cache_size = 4096\n";
    const SECRET: &[u8] = &[7; 32];
    let (file_path, context) = applying_to_file(&dir, INITIAL);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let identity = RaftRuntimeIdentity {
        node_id: 1,
        listen: listener.local_addr().unwrap(),
        peers: HashMap::new(),
        node_seed: [1; 32],
        next_node_seed: None,
        secret_digest: Sha256::digest(SECRET).into(),
        state_path: PathBuf::new(),
    };
    let handle = RaftServer {
        version: onetdns_core::VERSION,
        listener,
        peers: HashMap::new(),
        node: onetdns_cluster::RaftNode::new(
            1,
            vec![1],
            onetdns_cluster::Config::new(1 << 20, onetdns_cluster::PART_BYTES),
        ),
        tick: Duration::from_millis(10),
        secret: SECRET,
        seed: &identity.node_seed,
        next_seed: None,
    }
    .spawn(ReplicatedConfig {
        context: context.clone(),
    })
    .unwrap();
    let runtime = RaftRuntime {
        identity,
        apply: context,
        handle,
        _memory: Share::new(Holder::ClusterState.budget().clone()),
    };
    assert!(
        within(|| runtime.handle.is_leader()),
        "노드가 리더가 되지 못했습니다"
    );

    let held = config_write_lock().lock();
    let proposal = {
        let handle = runtime.handle.clone();
        std::thread::spawn(move || handle.propose(br#"{"patch":{"cache_size":8192}}"#, |_| Ok(0)))
    };
    let committed = || {
        let text = runtime.handle.status_json("Native", 1);
        let status = onetdns_core::json::parse(&text).unwrap();
        let index = |key| {
            status
                .get("self")
                .and_then(|node| node.get(key))
                .and_then(Json::as_u64)
                .unwrap()
        };
        index("commit_index") == 2 && index("last_applied") == 1
    };
    assert!(within(committed), "항목이 커밋되지 않았습니다");
    std::thread::sleep(Duration::from_millis(100));
    let stop = std::thread::spawn(move || runtime.stop());
    let stopped = within(|| stop.is_finished());
    drop(held);

    assert!(stopped, "설정 쓰기 잠금을 쥔 채 노드를 멈추지 못했습니다");
    stop.join().unwrap();
    assert!(
        proposal.join().unwrap().is_err(),
        "적용하지 않은 항목을 성공으로 알렸습니다"
    );
    assert_eq!(std::fs::read_to_string(&file_path).unwrap(), INITIAL);
}

#[test]
fn a_voter_change_names_one_node_to_add_or_remove() {
    for (body, change) in [
        (r#"{"add":4}"#, VoterChange::Add(4)),
        (r#"{"remove":4}"#, VoterChange::Remove(4)),
    ] {
        assert_eq!(voter_change(body), Ok(change));
    }
    for body in [
        "{}",
        r#"{"add":4,"remove":3}"#,
        r#"{"add":0}"#,
        r#"{"add":1.5}"#,
        r#"{"add":-1}"#,
        r#"{"add":"4"}"#,
        "[4]",
        "",
    ] {
        assert!(voter_change(body).is_err(), "{body}");
    }
}

/// A process with its configuration file and at most one Raft node.
struct Process {
    file: PathBuf,
    listen: SocketAddr,
    slot: RaftSlot,
    _dir: ScratchDir,
}

impl Process {
    fn new() -> Self {
        let dir = ScratchDir::new();
        Self {
            file: dir.join("onetdns.toml"),
            listen: onetdns_core::test_sockets::free_addr(),
            slot: Mutex::new(None),
            _dir: dir,
        }
    }

    fn text(&self) -> String {
        format!(
            "cluster_raft = true\ncluster_node_id = 1\ncluster_raft_listen = \"{}\"\n\
             cluster_raft_secret = \"{}\"\ncluster_raft_node_key = \"{}\"\n",
            self.listen,
            "a".repeat(32),
            "11".repeat(32)
        )
    }

    fn config(&self) -> Config {
        Config::from_toml_str(&self.text()).unwrap()
    }

    /// `started_with` is the configuration text a starting process has read.
    fn ensure(&self, cfg: &Config, started_with: Option<&str>) -> Arc<Signal> {
        let reload = Arc::<Signal>::default();
        let generation = RaftGenerationApply {
            reload: reload.clone(),
            hot_apply: Arc::new(|_, changed| Ok((true, changed.to_vec()))),
        };
        ensure_raft_runtime(
            &self.slot,
            cfg,
            started_with,
            Some(self.file.clone()),
            Arc::default(),
            Arc::default(),
            generation,
        )
        .unwrap();
        reload
    }

    fn running(&self) -> Option<(Arc<RaftApplyContext>, RaftHandle)> {
        let slot = self.slot.lock().unwrap();
        slot.as_ref()
            .map(|runtime| (runtime.apply.clone(), runtime.handle.clone()))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        stop(&self.slot);
    }
}

#[test]
fn a_new_generation_keeps_the_running_node_unless_its_identity_changes() {
    let process = Process::new();
    std::fs::write(&process.file, process.text()).unwrap();
    let term = |handle: &RaftHandle| {
        onetdns_core::json::parse(&handle.status_json("Native", 1))
            .unwrap()
            .get("self")
            .and_then(|node| node.get("term"))
            .and_then(onetdns_core::json::Json::as_u64)
            .unwrap()
    };

    process.ensure(&process.config(), None);
    let (started, handle) = process.running().unwrap();
    assert!(
        within(|| handle.is_leader()),
        "혼자인 노드는 리더가 되어야 합니다"
    );
    let memory = Holder::ClusterState.budget();
    assert!(
        memory.used() >= memory.limit(),
        "노드가 쓸 수 있는 메모리는 모두 노드의 몫이어야 합니다"
    );
    let elected = term(&handle);

    let reload = process.ensure(&process.config(), None);
    let (kept, _) = process.running().unwrap();
    assert!(
        Arc::ptr_eq(&started, &kept),
        "같은 노드를 요구하는 세대는 돌고 있는 노드를 그대로 써야 합니다"
    );
    assert!(
        Arc::ptr_eq(&kept.generation.lock().unwrap().reload, &reload),
        "남긴 노드는 새 세대에 항목을 적용해야 합니다"
    );
    assert!(
        handle.is_leader() && term(&handle) == elected,
        "남긴 리더는 선거 없이 리더로 남아야 합니다"
    );

    let change = br#"{"patch":{"cache_size":8192}}"#;
    handle.propose(change, |_| Ok(0)).unwrap();
    let mut next = process.config();
    next.cluster_raft_secret = "b".repeat(32).into();
    process.ensure(&next, None);
    let (replaced, _) = process.running().unwrap();
    assert!(
        !Arc::ptr_eq(&kept, &replaced),
        "공유 비밀이 바뀌면 노드를 새로 시작해야 합니다"
    );
    let restored = replaced.state.lock().unwrap().values.clone();
    assert_eq!(
        restored,
        agreed(change).values,
        "다시 시작한 노드가 로그에 남은 변경을 잃었습니다"
    );

    next.cluster_raft = false;
    process.ensure(&next, None);
    assert!(
        process.running().is_none(),
        "Raft 를 끈 설정에서는 노드를 멈춰야 합니다"
    );
}

#[test]
fn a_node_is_another_one_once_a_setting_it_runs_with_changes() {
    let process = Process::new();
    let cfg = process.config();
    let identity = |cfg: &Config| RaftRuntimeIdentity::of(cfg, Some(&process.file)).unwrap();
    let running = identity(&cfg);
    type Change = fn(&mut Config);
    let changes: [(&str, Change, bool); 7] = [
        ("cache_size", |cfg| cfg.cache_size = 1, false),
        ("node_id", |cfg| cfg.cluster_node_id = 2, true),
        (
            "listen",
            |cfg| cfg.cluster_raft_listen = Some("127.0.0.1:1".into()),
            true,
        ),
        (
            "peers",
            |cfg| {
                let key =
                    onetdns_core::to_hex(&onetdns_cluster::transport::node_public_key(&[2; 32]));
                cfg.cluster_raft_peers = vec![format!("2@127.0.0.1:2#{key}")];
            },
            true,
        ),
        (
            "node_key",
            |cfg| cfg.cluster_raft_node_key = "22".repeat(32).into(),
            true,
        ),
        (
            "next_node_key",
            |cfg| cfg.cluster_raft_next_node_key = "22".repeat(32).into(),
            true,
        ),
        (
            "secret",
            |cfg| cfg.cluster_raft_secret = "b".repeat(32).into(),
            true,
        ),
    ];
    for (setting, change, another) in changes {
        let mut next = cfg.clone();
        change(&mut next);
        let next = identity(&next);
        assert_eq!(next != running, another, "{setting}");
        assert_eq!(
            next.state_path != running.state_path,
            setting == "node_id",
            "{setting}: 노드마다 상태 파일이 하나씩 있어야 합니다"
        );
    }
}

#[test]
fn a_restarted_node_recovers_its_snapshot_and_the_changes_after_it() {
    let process = Process::new();
    let identity = RaftRuntimeIdentity::of(&process.config(), Some(&process.file)).unwrap();
    let changes = [
        br#"{"patch":{"cache_size":8192,"max_ttl":60}}"#.as_slice(),
        br#"{"patch":{"cache_size":512}}"#,
    ];
    let state_bytes = 1 << 20;
    let (mut node, _) = identity.recover(state_bytes).unwrap();
    while !node.is_leader() {
        node.tick();
    }
    for change in changes {
        let index = node.propose(change).unwrap();
        while node.last_applied() < index {
            node.mark_applied(node.last_applied() + 1).unwrap();
        }
        if node.snapshot().is_none() {
            node.compact(agreed(change).encode().unwrap()).unwrap();
        }
    }
    drop(node);

    let (_, state) = identity.recover(state_bytes).unwrap();
    let whole = agreed(br#"{"patch":{"cache_size":512,"max_ttl":60}}"#);
    assert_eq!(state.values, whole.values);
}

#[test]
fn a_starting_process_reverts_the_request_it_was_stopped_in() {
    let process = Process::new();
    let settled = process.text();
    let request = format!("{settled}blocked_response_ttl = 20\n");
    std::fs::write(&process.file, &request).unwrap();
    let recorded = RequestRecord::record(&process.file, &settled).unwrap();
    recorded.keep();
    let cfg = Config::from_toml_str(&request).unwrap();
    let in_file = || Config::read_text(&process.file).unwrap();

    process.ensure(&cfg, None);
    assert_eq!(
        in_file(),
        request,
        "설정을 적용하는 중에는 아직 끝나지 않은 요청을 되돌리지 않아야 합니다"
    );
    stop(&process.slot);
    let reload = process.ensure(&cfg, Some(&request));
    let reverted = Config::from_toml_str(&in_file()).unwrap();
    let default = Config::default().blocked_response_ttl;
    assert_eq!(reverted.blocked_response_ttl, default);
    assert!(reload.is_raised(), "되돌린 설정으로 다시 시작해야 합니다");
    assert!(!RequestRecord::path(&process.file).try_exists().unwrap());
}

#[test]
fn a_generation_taking_the_raft_port_stops_the_node_first() {
    let process = Process::new();
    let cfg = process.config();
    process.ensure(&cfg, None);
    let dashboard = |addr| Config {
        control_listen: Some(addr),
        ..cfg.clone()
    };

    let elsewhere = onetdns_core::test_sockets::free_addr();
    release_port_in(&process.slot, &dashboard(elsewhere));
    assert!(
        process.running().is_some(),
        "Raft 의 포트를 쓰지 않는 세대가 노드를 멈췄습니다"
    );
    release_port_in(&process.slot, &dashboard(process.listen));
    assert!(process.running().is_none());
    std::net::TcpListener::bind(process.listen).expect("멈춘 노드가 포트를 놓지 않았습니다");
}

fn applying_to_file(dir: &std::path::Path, text: &str) -> (PathBuf, Arc<RaftApplyContext>) {
    let file_path = dir.join("OnetDNS.toml");
    std::fs::write(&file_path, text).unwrap();
    let context = Arc::new(RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::default(),
            hot_apply: Arc::new(|_, changed| Ok((true, changed.to_vec()))),
        },
        RaftConfigSnapshot::default(),
    ));
    (file_path, context)
}

#[test]
fn a_peer_answering_ok_is_healthy() {
    let peer =
        onetdns_core::test_sockets::answer_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
    let status = peer_cluster_status_json(&[format!("http://{peer}")], "forward", 1, &resolver);
    assert!(
        status.contains(&format!("\"url\":\"http://{peer}\",\"healthy\":true")),
        "ok 로 답한 상대를 건강하지 않다고 봤습니다: {status}"
    );
}

fn within(done: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !done() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}
