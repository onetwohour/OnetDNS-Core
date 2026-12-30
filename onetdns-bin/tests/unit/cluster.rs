use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::sync::{Arc, Mutex};

use onetdns_config::Config;

use crate::config::edit::{json_to_raft_toml_literal, rewrite_config_kv, MAX_RAFT_VALUE_DEPTH};
use crate::config::HotConfigApply;

#[test]
/// Replicating them would give every node the same key.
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
        let patch =
            onetdns_core::json::parse(&format!(r#"{{"{key}":"secret"}}"#)).expect("valid JSON");
        assert!(validate_raft_patch_scope(&patch).is_err(), "{key}");
    }
    let safe = onetdns_core::json::parse(r#"{"cache_size":4096}"#).unwrap();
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
        let patch = onetdns_core::json::Json::Obj(vec![(
            key.to_string(),
            onetdns_core::json::Json::Str("replacement".into()),
        )]);
        assert!(validate_raft_patch_scope(&patch).is_err(), "{key}");
    }
}

#[test]
fn raft_config_snapshot_is_compact_typed_and_last_write_wins() {
    let mut state = RaftConfigSnapshot::default();
    state.merge(
        decode_raft_command_patch(br#"{"patch":{"cache_size":1024,"mode":"personal"}}"#).unwrap(),
    );
    state.merge(
        decode_raft_command_patch(
            br#"{"patch":{"cache_size":4096,"blocklist_urls":["https://example.test/a"]}}"#,
        )
        .unwrap(),
    );

    let encoded = state.encode().unwrap();
    assert!(encoded.len() < 512, "최신 값만 보유해 로그보다 작아야 함");
    let decoded = RaftConfigSnapshot::decode(&encoded).unwrap();
    assert_eq!(
        decoded.values.get("cache_size"),
        Some(&onetdns_core::json::Json::Num(4096.0))
    );
    assert!(decoded.values.contains_key("mode"));
    assert!(decoded.values.contains_key("acl_allow"));
    assert!(decoded.values.contains_key("blocklist_urls"));
    assert_eq!(
        decoded.encode().unwrap(),
        encoded,
        "정렬된 canonical 인코딩"
    );

    let mut trailing = encoded;
    trailing.push(0);
    assert!(RaftConfigSnapshot::decode(&trailing).is_err());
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

    let mut state = RaftConfigSnapshot::default();
    state.merge(decode_raft_command_patch(command).unwrap());
    let encoded = state.encode().unwrap();
    let later = |kind: u64| {
        let mut bytes = encoded.clone();
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&5u32.to_be_bytes());
        bytes.extend_from_slice(b"later");
        RaftConfigSnapshot::decode(&bytes).map(|state| state.values)
    };
    assert_eq!(later(7).unwrap(), state.values);
    let refused = later(onetdns_cluster::raft::MUST_UNDERSTAND | 7)
        .err()
        .unwrap_or_default();
    assert!(refused.contains("later release"), "{refused}");
}

/// Applies nothing: a check or an empty state must not reach the config file.
fn context_holding(state: RaftConfigSnapshot) -> RaftApplyContext {
    RaftApplyContext::new(
        None,
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            hot_apply: Arc::new(|_, _| panic!("설정을 적용하면 안 됩니다")),
        },
        state,
    )
}

#[test]
/// A log of only new leaders' empty entries still comes due for a snapshot, and a node that
/// stopped there could not start again.
fn an_empty_state_still_snapshots() {
    let empty = RaftConfigSnapshot::default().encode().unwrap();
    let mut machine = ReplicatedConfig {
        context: Arc::new(context_holding(RaftConfigSnapshot::default())),
    };
    machine.install(&empty).unwrap();
    assert!(machine.context.state.lock().unwrap().values.is_empty());
}

#[test]
/// Once committed, a state the snapshot cannot hold would stop every node at its next snapshot.
/// Each entry here is small, but the state they build together is not.
fn an_entry_whose_state_the_snapshot_cannot_hold_is_refused() {
    use onetdns_core::json::Json;
    let rules = Json::Arr(vec![Json::Str("x".repeat(1000)); 240]);
    let change = |n: usize| vec![(format!("key{n}"), rules.clone())];
    let mut state = RaftConfigSnapshot::default();

    let mut accepted = 0;
    while accepted < 16 && state.check_change(&change(accepted)).is_ok() {
        state.merge(change(accepted));
        accepted += 1;
    }
    assert!(
        (2..16).contains(&accepted),
        "항목마다 작지만 쌓인 상태는 상한에 닿아야 합니다: {accepted}"
    );
    state.encode().unwrap();
    assert!(
        state.check_change(&change(0)).is_ok(),
        "같은 키의 값을 바꾸면 크기가 그대로입니다"
    );
    assert_eq!(state.values.len(), accepted);
}

#[test]
/// One that writes `MAX_CHANGE_BYTES` and deletes every other shared key.
fn the_largest_change_fits_in_an_entry() {
    let dir = ScratchDir::new();
    use onetdns_core::json::Json;
    let (_, context) = applying_to_file(&dir, "");
    let change = |rule_len: usize| {
        let mut patch: Vec<_> = onetdns_config::KEYS
            .iter()
            .map(|key| key.name)
            .filter(|&name| !keys::node_local(name) && name != "block_rules")
            .map(|name| (name.to_string(), Json::Null))
            .collect();
        let rule = Json::Str("x".repeat(rule_len));
        patch.push(("block_rules".to_string(), Json::Arr(vec![rule])));
        assert_eq!(patch.len(), MAX_RAFT_KEYS);
        raft_command(Json::Obj(patch))
    };
    let filled = crate::config::edit::MAX_CHANGE_BYTES - "block_rules = [\"\"]\n".len();

    let longest = change(filled);
    context.config_after(&longest).unwrap();
    assert!(
        longest.len() <= MAX_RAFT_COMMAND_BYTES,
        "{} > {MAX_RAFT_COMMAND_BYTES}",
        longest.len()
    );

    let mut too_many = vec![("cache_size".to_string(), Json::Num(1.0))];
    too_many.extend((0..MAX_RAFT_KEYS).map(|n| (format!("key{n}"), Json::Null)));
    assert!(
        decode_raft_command_patch(&raft_command(Json::Obj(too_many))).is_err(),
        "공유 키보다 많은 키를 댄 항목을 받아들였습니다"
    );
}

/// Mixes table arrays and per-node settings; shared by the replication tests.
const CLUSTER_FIXTURE: &str = "listen = [\"127.0.0.1:53\"]\ncontrol_listen = \"127.0.0.1:8080\"\nblock_rules = [\"ads.example\"]\ncache_size = 4096\nsafe_browsing = true\n\n[[clients]]\nname = \"kid \\\"room\\\"\"\nids = [\"192.0.2.0/24\"]\nblock = [\"games.example\"]\nsafe_search = true\n\n[[local_zones]]\nname = \"lan\"\nkind = \"static\"\nrecords = [\"nas.lan 192.0.2.10\", \"lan 192.0.2.1\"]\n\n[[rewrites]]\ndomain = \"rw.example\"\nanswer = \"192.0.2.53\"\n";

#[test]
/// Table arrays are written as inline tables, so the file looks different but must parse to the
/// same value. Per-node settings are not carried; the receiving node keeps its own.
fn cluster_changes_replay_to_identical_values_on_another_node() {
    let changes = cluster_config_changes("", CLUSTER_FIXTURE).unwrap();
    let keys: Vec<&str> = changes.iter().map(|(key, _)| key.as_str()).collect();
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

    let command = onetdns_core::json::Json::Obj(vec![(
        "patch".to_string(),
        onetdns_core::json::Json::Obj(changes),
    )])
    .to_text();
    let patch = decode_raft_command_patch(command.as_bytes()).unwrap();
    let mut snapshot = RaftConfigSnapshot::default();
    snapshot.merge(patch.clone());
    let restored = RaftConfigSnapshot::decode(&snapshot.encode().unwrap()).unwrap();
    assert_eq!(restored.patch(), snapshot.patch());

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
/// JSON does not tell `2.0` from `2`, so a float would come back an integer on every node.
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
    assert_eq!(
        changes,
        vec![("safe_browsing".to_string(), onetdns_core::json::Json::Null)]
    );
    let mut snapshot = RaftConfigSnapshot::default();
    snapshot.merge(decode_raft_command_patch(br#"{"patch":{"safe_browsing":null}}"#).unwrap());
    let restored = RaftConfigSnapshot::decode(&snapshot.encode().unwrap()).unwrap();
    assert_eq!(
        restored.values.get("safe_browsing"),
        Some(&onetdns_core::json::Json::Null)
    );
}

#[test]
fn raft_snapshot_rejects_nested_null_and_excessive_depth() {
    use onetdns_core::json::Json;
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
/// An entry carries a value of any number of items that fits its bytes.
fn a_long_array_of_short_values_replicates() {
    use onetdns_core::json::Json;
    let rules = vec![Json::Str("a".to_string()); 150_000];
    let command = raft_command(Json::Obj(vec![(
        "block_rules".to_string(),
        Json::Arr(rules.clone()),
    )]));
    assert!(command.len() <= MAX_RAFT_COMMAND_BYTES);
    let mut state = RaftConfigSnapshot::default();
    state.merge(decode_raft_command_patch(&command).unwrap());
    let restored = RaftConfigSnapshot::decode(&state.encode().unwrap()).unwrap();
    assert_eq!(restored.values.get("block_rules"), Some(&Json::Arr(rules)));
}

#[test]
/// A key that is not a setting name could end its line in the config file and set a per-node
/// setting on every node.
fn only_shared_setting_names_replicate() {
    let dir = ScratchDir::new();
    use onetdns_core::json::Json;
    let (_, context) = applying_to_file(&dir, "blocked_response_ttl = 10\n");
    let listen = Json::Arr(vec![Json::Str("127.0.0.1:5353".to_string())]);
    for key in ["cache_size = 1\nlisten", "Cache_Size", "no_such_setting"] {
        let entry = raft_command(Json::Obj(vec![(key.to_string(), listen.clone())]));
        assert!(context.config_after(&entry).is_err(), "{key:?}");
        let mut state = RaftConfigSnapshot::default();
        state.merge(vec![(key.to_string(), listen.clone())]);
        assert!(
            RaftConfigSnapshot::decode(&state.encode().unwrap()).is_err(),
            "{key:?}"
        );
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
        decode_raft_snapshot_value(&bytes, &mut 0, 0)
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
    let patch = parse_cluster_proposal(r#" { "patch" : { "cache_size" : 4.096e3 } } "#).unwrap();
    assert_eq!(raft_command(patch), br#"{"patch":{"cache_size":4096}}"#);
    for invalid in [
        r#"{"cache_size":4096}"#,
        r#"{"patch":{}}"#,
        r#"{"patch":[]}"#,
        "[]",
    ] {
        assert!(parse_cluster_proposal(invalid).is_err(), "{invalid}");
    }
    let keys = (0..=MAX_RAFT_KEYS)
        .map(|n| (format!("key{n}"), onetdns_core::json::Json::Null))
        .collect();
    let too_many = raft_command(onetdns_core::json::Json::Obj(keys));
    assert!(parse_cluster_proposal(std::str::from_utf8(&too_many).unwrap()).is_err());
}

#[test]
fn raft_config_patch_uses_hot_apply_without_restart() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-hot.toml");
    std::fs::write(&file_path, "blocked_response_ttl = 10\n").unwrap();
    let path = Some(file_path.clone());
    let previous = Arc::new(Mutex::new(None));
    let applied = Arc::new(Mutex::new(None));
    let reload = Arc::new(std::sync::atomic::AtomicBool::new(false));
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
    assert!(!reload.load(std::sync::atomic::Ordering::Acquire));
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
/// Refusing a committed entry would stop Raft on this node, and every restart would stop at the
/// same entry.
fn a_committed_change_this_node_cannot_run_is_saved() {
    let dir = ScratchDir::new();
    let name = format!("{}-{}", std::process::id(), onetdns_core::unix_now());
    let file_path = dir.join(format!("raft-unrunnable-{name}.toml"));
    // This node's own anchor file is gone, which fails the runtime check for any change.
    let anchor = dir.join(format!("raft-no-anchor-{name}.txt"));
    let original = format!("dnssec_anchor_file = '{}'\n", anchor.display());
    std::fs::write(&file_path, &original).unwrap();
    let applied = Arc::new(Mutex::new(None));
    let reload = Arc::new(std::sync::atomic::AtomicBool::new(false));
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
    assert!(!reload.load(std::sync::atomic::Ordering::Acquire));
}

#[test]
/// The leader judged the agreed values with its own settings; this node's settings can make them
/// invalid here, which must not refuse them either.
fn a_committed_change_that_does_not_fit_this_node_is_saved() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-misfit.toml");
    // The agreed upstream below is this node's own listener.
    std::fs::write(&file_path, "listen = [\"127.0.0.1:53\"]\n").unwrap();
    let applied = Arc::new(Mutex::new(None));
    let context = RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        applied.clone(),
        RaftGenerationApply {
            reload: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
/// The file still goes back to what the cluster agreed on, and the client hears that the change it
/// asked for keeps serving here.
fn a_revert_this_node_cannot_run_is_saved_and_reported() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-revert-unrunnable.toml");
    std::fs::write(&file_path, "blocked_response_ttl = 20\n").unwrap();
    let context = RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
/// The leader saves a request before it proposes it, so a node that stopped in between would keep
/// a change the cluster never took.
fn a_request_the_last_run_left_pending_is_reverted() {
    use onetdns_core::json::Json;
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-pending.toml");
    let request = "blocked_response_ttl = 20\ncache_size = 512\n";
    std::fs::write(&file_path, request).unwrap();
    let mut agreed = RaftConfigSnapshot::default();
    agreed.merge(vec![("cache_size".to_string(), Json::Num(256.0))]);
    let context = RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            hot_apply: Arc::new(|_, _| panic!("a start applies nothing")),
        },
        agreed,
    );
    let record = RequestRecord::path(&file_path);

    drop(RequestRecord::record(&file_path, "blocked_response_ttl = 10\n").unwrap());
    assert!(!record.exists(), "끝난 요청의 기록이 남았습니다");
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
    assert!(!record.exists());
    context.revert_pending().unwrap();
}

#[test]
fn an_entry_that_would_not_apply_here_is_refused_before_it_is_proposed() {
    let dir = ScratchDir::new();
    use onetdns_core::json::Json;
    let file_path = dir.join("raft-check.toml");
    std::fs::write(&file_path, "blocked_response_ttl = 10\n").unwrap();
    let hot_apply: HotConfigApply = Arc::new(|_, _| panic!("a check applies nothing"));
    let context = |path, state| {
        RaftApplyContext::new(
            path,
            Arc::new(Mutex::new(None)),
            Arc::new(Mutex::new(None)),
            RaftGenerationApply {
                reload: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                hot_apply: hot_apply.clone(),
            },
            state,
        )
    };
    let with_file = context(Some(file_path.clone()), RaftConfigSnapshot::default());
    let rules_entry = |rule: &str| {
        Json::Obj(vec![(
            "patch".to_string(),
            Json::Obj(vec![(
                "block_rules".to_string(),
                Json::Arr(vec![Json::Str(rule.to_string())]),
            )]),
        )])
        .to_text()
    };

    let config = with_file
        .config_after(br#"{"patch":{"blocked_response_ttl":11}}"#)
        .unwrap();
    assert_eq!(config.blocked_response_ttl, 11);
    with_file
        .config_after(br#"{"patch":{"blocked_response_ttl":null}}"#)
        .unwrap();
    for refused in [
        r#"{"patch":{"blocked_response_ttl":"11"}}"#,
        r#"{"patch":{"version":1}}"#,
        r#"{"patch":{"block_rules":[1]}}"#,
        r#"{"patch":{"no_such_setting":1}}"#,
    ] {
        assert!(
            with_file.config_after(refused.as_bytes()).is_err(),
            "{refused}"
        );
    }

    let large = rules_entry(&"x".repeat(200_000));
    with_file.config_after(large.as_bytes()).unwrap();
    let mut nearly_full = RaftConfigSnapshot::default();
    nearly_full.merge(vec![(
        "key0".to_string(),
        Json::Str("x".repeat(onetdns_cluster::raft::MAX_SNAPSHOT_BYTES - 100_000)),
    )]);
    assert!(
        context(Some(file_path.clone()), nearly_full)
            .config_after(large.as_bytes())
            .is_err(),
        "스냅숏에 담지 못할 상태를 받아들였습니다"
    );
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "blocked_response_ttl = 10\n"
    );
    assert!(context(None, RaftConfigSnapshot::default())
        .config_after(br#"{"patch":{"blocked_response_ttl":11}}"#)
        .is_err());
}

#[test]
fn raft_generation_switch_cannot_lose_a_concurrent_restart_change() {
    let dir = ScratchDir::new();
    let file_path = dir.join("raft-generation.toml");
    const INITIAL: &str = "cache_size = 4096\n";
    std::fs::write(&file_path, INITIAL).unwrap();
    let old_reload = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let new_reload = Arc::new(std::sync::atomic::AtomicBool::new(false));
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
        new_reload.load(std::sync::atomic::Ordering::Acquire),
        "적용이 전환 전이면 파일 차이를 감지하고, 전환 후면 새 콜백을 깨워야 합니다"
    );
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "cache_size = 8192\n"
    );
}

#[test]
/// A request the cluster did not take reverts only what it changed. What the cluster committed
/// meanwhile stays, and a key both touched goes back to the cluster's value, or this node's file
/// would no longer hold what the cluster agreed on.
fn a_revert_undoes_only_the_request() {
    let dir = ScratchDir::new();
    const BEFORE: &str = "workers = 2\ncache_size = 4096\nblocked_response_ttl = 10\nmin_ttl = 5\n";
    const AFTER: &str = "workers = 4\ncache_size = 4096\nblocked_response_ttl = 20\nmin_ttl = 6\nlist_refresh_secs = 7200\n";
    // Written by another writer once the request was done; only `after` tells it from the request.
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
                reload: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
/// A hot apply that changes cluster keys stops Raft while it holds the config write lock, and waits
/// for the apply thread to end. An entry or a snapshot waiting for that lock must give up, or
/// neither would ever go on.
fn an_apply_waiting_for_the_config_lock_gives_up_when_raft_stops() {
    let dir = ScratchDir::new();
    const INITIAL: &str = "cache_size = 4096\n";
    let (file_path, context) = applying_to_file(&dir, INITIAL);
    let mut agreed = RaftConfigSnapshot::default();
    agreed.merge(decode_raft_command_patch(br#"{"patch":{"cache_size":2048}}"#).unwrap());
    let snapshot = agreed.encode().unwrap();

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
    // Lets both reach the wait, so the stop has to wake them.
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
/// The same on a running node: stopping it while holding the config write lock, with a committed
/// entry waiting for that lock, must end.
fn a_node_stops_under_the_config_lock_while_an_entry_waits_for_it() {
    let dir = ScratchDir::new();
    use onetdns_core::json::Json;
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
        version: crate::update::VERSION,
        listener,
        peers: HashMap::new(),
        node: onetdns_cluster::RaftNode::new(
            1,
            vec![1],
            onetdns_cluster::Config::new(MAX_RAFT_COMMAND_BYTES),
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
    };
    assert!(
        within(|| runtime.handle.is_leader()),
        "노드가 리더가 되지 못했습니다"
    );

    let held = config_write_lock().lock();
    let proposal = {
        let handle = runtime.handle.clone();
        std::thread::spawn(move || {
            handle.propose(br#"{"patch":{"cache_size":8192}}"#.to_vec(), |_| Ok(()))
        })
    };
    let committed = || {
        let status = onetdns_core::json::parse(&runtime.handle.status_json("Native", 1)).unwrap();
        let index = |key| {
            status
                .get("self")
                .and_then(|node| node.get(key))
                .and_then(Json::as_u64)
                .unwrap()
        };
        // The first entry is the leader's own.
        index("commit_index") == 2 && index("last_applied") == 1
    };
    assert!(within(committed), "항목이 커밋되지 않았습니다");
    // Lets the apply thread reach the wait, so the stop has to wake it.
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
/// A generation that asks for the node already running keeps it, so its leader stays leader. A
/// changed identity replaces the node, and a config without Raft stops it.
fn a_new_generation_keeps_the_running_node_unless_its_identity_changes() {
    // The node keeps its state and log beside the config file.
    let dir = ScratchDir::new();
    let file_path = dir.join("onetdns.toml");
    let config = |raft: bool, secret: &str| {
        Config::from_toml_str(&format!(
            "cluster_raft = {raft}\ncluster_node_id = 1\ncluster_raft_listen = \"127.0.0.1:0\"\n\
             cluster_raft_secret = \"{}\"\ncluster_raft_node_key = \"{}\"\n",
            secret.repeat(32),
            "11".repeat(32)
        ))
        .unwrap()
    };
    let slot: RaftSlot = Mutex::new(None);
    let ensure = |cfg: &Config, reload: &Arc<std::sync::atomic::AtomicBool>| {
        ensure_raft_runtime(
            &slot,
            cfg,
            None,
            Some(file_path.clone()),
            Arc::new(Mutex::new(None)),
            Arc::new(Mutex::new(None)),
            RaftGenerationApply {
                reload: reload.clone(),
                hot_apply: Arc::new(|_, changed| Ok((true, changed.to_vec()))),
            },
        )
        .unwrap()
    };
    let running = || {
        slot.lock()
            .unwrap()
            .as_ref()
            .map(|runtime| (runtime.apply.clone(), runtime.handle.clone()))
    };
    let term = |handle: &RaftHandle| {
        onetdns_core::json::parse(&handle.status_json("Native", 1))
            .unwrap()
            .get("self")
            .and_then(|node| node.get("term"))
            .and_then(onetdns_core::json::Json::as_u64)
            .unwrap()
    };

    ensure(&config(true, "a"), &Arc::default());
    let (started, handle) = running().unwrap();
    assert!(
        within(|| handle.is_leader()),
        "혼자인 노드는 리더가 되어야 합니다"
    );
    let elected = term(&handle);

    let reload = Arc::default();
    ensure(&config(true, "a"), &reload);
    let (kept, _) = running().unwrap();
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

    ensure(&config(true, "b"), &Arc::default());
    let (replaced, _) = running().unwrap();
    assert!(
        !Arc::ptr_eq(&kept, &replaced),
        "공유 비밀이 바뀌면 노드를 새로 시작해야 합니다"
    );

    ensure(&config(false, "b"), &Arc::default());
    assert!(
        running().is_none(),
        "Raft 를 끈 설정에서는 노드를 멈춰야 합니다"
    );
}

#[test]
/// A generation whose dashboard takes the port of the running node stops the node first, so the
/// dashboard can open there; one that leaves the port keeps the node.
fn a_generation_taking_the_raft_port_stops_the_node_first() {
    let dir = ScratchDir::new();
    let (listener, _, port) = crate::testing::tcp_udp_test_listeners();
    drop(listener);
    let cfg = Config::from_toml_str(&format!(
        "cluster_raft = true\ncluster_node_id = 1\ncluster_raft_listen = \"{port}\"\n\
         cluster_raft_secret = \"{}\"\ncluster_raft_node_key = \"{}\"\n",
        "a".repeat(32),
        "11".repeat(32)
    ))
    .unwrap();
    let slot: RaftSlot = Mutex::new(None);
    ensure_raft_runtime(
        &slot,
        &cfg,
        None,
        Some(dir.join("onetdns.toml")),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::default(),
            hot_apply: Arc::new(|_, changed| Ok((true, changed.to_vec()))),
        },
    )
    .unwrap();
    let dashboard = |addr| Config {
        control_listen: Some(addr),
        ..cfg.clone()
    };

    let elsewhere = crate::testing::tcp_udp_test_listeners().2;
    release_port_in(&slot, &dashboard(elsewhere));
    assert!(
        slot.lock().unwrap().is_some(),
        "Raft 의 포트를 쓰지 않는 세대가 노드를 멈췄습니다"
    );
    release_port_in(&slot, &dashboard(port));
    assert!(slot.lock().unwrap().is_none());
    std::net::TcpListener::bind(port).expect("멈춘 노드가 포트를 놓지 않았습니다");
}

/// A config file holding `text`, and a context that applies entries to it.
fn applying_to_file(dir: &std::path::Path, text: &str) -> (PathBuf, Arc<RaftApplyContext>) {
    let file_path = dir.join("OnetDNS.toml");
    std::fs::write(&file_path, text).unwrap();
    let context = Arc::new(RaftApplyContext::new(
        Some(file_path.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(None)),
        RaftGenerationApply {
            reload: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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

/// Whether `done` comes true within ten seconds, far longer than any of these waits takes.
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
