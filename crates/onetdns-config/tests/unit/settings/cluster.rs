use super::*;
use onetdns_core::SecretString;

#[test]
fn raft_secrets_are_shared_and_redacted() {
    let shared: SecretString = "cluster-shared-secret-32-bytes!!".to_string().into();
    let node: SecretString = "0123456789abcdef0123456789abcdef".to_string().into();
    let shared_clone = shared.clone();
    let node_clone = node.clone();

    assert_eq!(shared.as_ptr(), shared_clone.as_ptr());
    assert_eq!(node.as_ptr(), node_clone.as_ptr());
    assert_eq!(format!("{shared:?}"), "<redacted>");
    assert_eq!(format!("{node:?}"), "<redacted>");
}

#[test]
/// Name resolution there would loop during startup.
fn raft_addresses_never_require_os_dns() {
    let pubkey = "b".repeat(64);
    let mut config = Config {
        cluster_raft: true,
        cluster_node_id: 1,
        cluster_raft_listen: Some("127.0.0.1:7001".into()),
        cluster_raft_peers: vec![format!("2@[::1]:7002#{pubkey}")],
        cluster_raft_secret: "x".repeat(32).into(),
        cluster_raft_node_key: "a".repeat(64).into(),
        ..Config::default()
    };
    assert!(config.validate().is_ok());

    config.cluster_raft_listen = Some("localhost:7001".into());
    assert!(config.validate().is_err());

    config.cluster_raft_listen = Some("127.0.0.1:7001".into());
    config.cluster_raft_peers = vec![format!("2@raft-peer.example:7002#{pubkey}")];
    assert!(config.validate().is_err());
}

#[test]
/// A DNS or dashboard listener on Raft's port leaves one of them unable to bind.
fn raft_takes_a_port_no_other_listener_has() {
    let mut config = Config {
        cluster_raft: true,
        cluster_node_id: 1,
        cluster_raft_listen: Some("127.0.0.1:7001".into()),
        cluster_raft_peers: vec![format!("2@127.0.0.1:7002#{}", "b".repeat(64))],
        cluster_raft_secret: "x".repeat(32).into(),
        cluster_raft_node_key: "a".repeat(64).into(),
        ..Config::default()
    };
    assert!(config.validate().is_ok());
    config.listen = vec!["0.0.0.0:7001".parse().unwrap()];
    assert!(
        config.validate().is_err(),
        "DNS 리스너와 포트가 겹치면 거부해야 합니다"
    );
    config.listen = Config::default().listen;
    config.control_listen = Some("127.0.0.1:7001".parse().unwrap());
    assert!(
        config.validate().is_err(),
        "관리 리스너와 포트가 겹치면 거부해야 합니다"
    );
}

#[test]
/// Without them anyone could join consensus. As a warning the check would pass and the server
/// still not start; a node without public keys drops out at runtime, so each such node would
/// lead alone and consensus would split.
fn raft_requires_node_key_and_peer_pubkeys() {
    let pubkey = "b".repeat(64);
    let base = Config {
        cluster_raft: true,
        cluster_node_id: 1,
        cluster_raft_listen: Some("127.0.0.1:7001".into()),
        cluster_raft_peers: vec![format!("2@127.0.0.1:7002#{pubkey}")],
        cluster_raft_secret: "x".repeat(32).into(),
        cluster_raft_node_key: "a".repeat(64).into(),
        ..Config::default()
    };
    assert!(base.validate().is_ok());

    let mut no_key = base.clone();
    no_key.cluster_raft_node_key = String::new().into();
    assert!(no_key.validate().is_err());

    let mut short_secret = base.clone();
    short_secret.cluster_raft_secret = "x".repeat(31).into();
    assert!(short_secret.validate().is_err());

    let mut no_peer_key = base.clone();
    no_peer_key.cluster_raft_peers = vec!["2@127.0.0.1:7002".into()];
    assert!(no_peer_key.validate().is_err());

    let mut dup_pubkey = base.clone();
    dup_pubkey.cluster_raft_peers = vec![
        format!("2@127.0.0.1:7002#{pubkey}"),
        format!("3@127.0.0.1:7003#{}", pubkey.to_uppercase()),
    ];
    assert!(dup_pubkey.validate().is_err(), "중복 peer 공개키는 거부");
}

#[test]
/// The current key can take the next one's value before the next one is removed, so the node
/// signs with the new key without a moment in which it signs with the old one alone.
fn a_next_node_key_equal_to_the_current_one_leaves_nothing_pending() {
    let mut config = Config {
        cluster_raft: true,
        cluster_node_id: 1,
        cluster_raft_listen: Some("127.0.0.1:7001".into()),
        cluster_raft_peers: vec![format!("2@127.0.0.1:7002#{}", "b".repeat(64))],
        cluster_raft_secret: "x".repeat(32).into(),
        cluster_raft_node_key: "a".repeat(64).into(),
        ..Config::default()
    };
    let seeds = |config: &Config| config.raft_node_seeds().ok();
    assert_eq!(seeds(&config), Some(([0xaa; 32], None)));

    config.cluster_raft_next_node_key = "c".repeat(64).into();
    assert!(config.validate().is_ok());
    assert_eq!(seeds(&config), Some(([0xaa; 32], Some([0xcc; 32]))));

    config.cluster_raft_node_key = "c".repeat(64).into();
    assert!(config.validate().is_ok());
    assert_eq!(seeds(&config), Some(([0xcc; 32], None)));

    config.cluster_raft_next_node_key = "c".repeat(63).into();
    assert!(config.validate().is_err(), "64자리가 아닌 다음 키는 거부");
}

#[test]
fn cluster_peers_requires_https_off_loopback() {
    assert!(Config::from_toml_str("cluster_peers = [\"http://127.0.0.1:8553\"]\n").is_ok());
    assert!(Config::from_toml_str("cluster_peers = [\"http://localhost:8553\"]\n").is_ok());
    assert!(Config::from_toml_str("cluster_peers = [\"http://[::1]:8553\"]\n").is_ok());
    assert!(Config::from_toml_str("cluster_peers = [\"https://node2.example:8553\"]\n").is_ok());

    assert!(Config::from_toml_str("cluster_peers = [\"http://node2.example:8553\"]\n").is_err());
    assert!(Config::from_toml_str("cluster_peers = [\"http://10.0.0.2\"]\n").is_err());
    assert!(Config::from_toml_str("cluster_peers = [\"node2.example\"]\n").is_err());
    assert!(Config::from_toml_str("cluster_peers = [\"https://\"]\n").is_err());
}
