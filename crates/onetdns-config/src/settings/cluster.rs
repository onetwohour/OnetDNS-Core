//! Cluster keys: peers and Raft.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use onetdns_core::from_hex_array;

use super::load::ConfigError;
use crate::keys::Config;

/// Another Raft node, as a `cluster_raft_peers` entry names it.
pub struct RaftPeer {
    pub id: u64,
    pub address: SocketAddr,
    pub public_key: [u8; 32],
}

impl RaftPeer {
    fn parse(entry: &str) -> Result<Self, ConfigError> {
        let Some((id, rest)) = entry.split_once('@') else {
            return Err(ConfigError::Invalid(format!(
                "Write each `cluster_raft_peers` entry as `node-number@IP-address:port#public-key`: '{entry}'"
            )));
        };
        let Some((address, public_key)) = rest.split_once('#') else {
            return Err(ConfigError::Invalid(format!(
                "Each cluster_raft_peers entry needs a 64-digit hex public key for node authentication: '{entry}'"
            )));
        };
        let Ok(id) = id.trim().parse() else {
            return Err(ConfigError::Invalid(format!(
                "Invalid node ID in cluster_raft_peers: '{entry}'"
            )));
        };
        let Ok(address) = address.trim().parse() else {
            return Err(ConfigError::Invalid(format!(
                "Write `cluster_raft_peers` entries as `node-number@numeric-IP:port#public-key`, which needs no operating system DNS lookup: '{entry}'"
            )));
        };
        let Some(public_key) = from_hex_array(public_key.trim()) else {
            return Err(ConfigError::Invalid(format!(
                "The public key in `cluster_raft_peers` must be a 64-digit hex Ed25519 public key: '{entry}'"
            )));
        };
        Ok(Self {
            id,
            address,
            public_key,
        })
    }
}

impl Config {
    pub fn raft_listen(&self) -> Result<SocketAddr, ConfigError> {
        self.cluster_raft_listen
            .as_deref()
            .and_then(|address| address.trim().parse().ok())
            .ok_or_else(|| {
                ConfigError::Invalid(
                    "Set `cluster_raft_listen` to a numeric IP address and port that need no operating system DNS lookup"
                        .into(),
                )
            })
    }

    /// The address Raft listens on when it is on.
    pub fn raft_addr(&self) -> Option<SocketAddr> {
        self.cluster_raft.then(|| self.raft_listen().ok()).flatten()
    }

    pub fn raft_peers(&self) -> Result<Vec<RaftPeer>, ConfigError> {
        self.cluster_raft_peers
            .iter()
            .map(|entry| RaftPeer::parse(entry))
            .collect()
    }

    /// This node's Raft signing seed and, during a key change, the one the other nodes move to. A
    /// next key equal to the current one leaves nothing pending, so the current key can take its
    /// value before the next one is removed.
    pub fn raft_node_seeds(&self) -> Result<([u8; 32], Option<[u8; 32]>), ConfigError> {
        let Some(seed) = from_hex_array(self.cluster_raft_node_key.trim()) else {
            return Err(ConfigError::Invalid(
                "cluster_raft needs a 64-digit hex Ed25519 seed in cluster_raft_node_key".into(),
            ));
        };
        let next = self.cluster_raft_next_node_key.trim();
        if next.is_empty() {
            return Ok((seed, None));
        }
        let Some(next) = from_hex_array(next) else {
            return Err(ConfigError::Invalid(
                "`cluster_raft_next_node_key` must be a 64-digit hex Ed25519 seed".into(),
            ));
        };
        Ok((seed, (next != seed).then_some(next)))
    }

    pub(super) fn check_cluster(&self) -> Result<(), ConfigError> {
        for peer in &self.cluster_peers {
            validate_cluster_peer_url(peer)?;
        }

        if self.cluster_raft {
            if self.cluster_node_id == 0 {
                return Err(ConfigError::Invalid(
                    "With Raft, set `cluster_node_id` to a nonzero node number".into(),
                ));
            }
            self.raft_listen()?;
            if self.cluster_raft_secret.len() < 32 {
                return Err(ConfigError::Invalid(
                    "With Raft, set `cluster_raft_secret` to at least 32 bytes".into(),
                ));
            }
            self.raft_node_seeds()?;
            let mut ids = HashSet::new();
            let mut public_keys = HashSet::new();
            for RaftPeer { id, public_key, .. } in self.raft_peers()? {
                if id == 0 || id == self.cluster_node_id {
                    return Err(ConfigError::Invalid(format!(
                        "The node number in a `cluster_raft_peers` entry cannot be 0 or this node's own: {id}"
                    )));
                }
                if !ids.insert(id) {
                    return Err(ConfigError::Invalid(format!(
                        "The same node ID appears twice in cluster_raft_peers: {id}"
                    )));
                }
                if !public_keys.insert(public_key) {
                    return Err(ConfigError::Invalid(format!(
                        "Several nodes in cluster_raft_peers use the same public key: node {id}"
                    )));
                }
            }
        }

        Ok(())
    }
}

fn validate_cluster_peer_url(raw: &str) -> Result<(), ConfigError> {
    let peer = raw.trim();
    let Some(host_port) = peer
        .strip_prefix("https://")
        .or_else(|| peer.strip_prefix("http://"))
    else {
        return Err(ConfigError::Invalid(format!(
            "`cluster_peers` entries must be `https://host[:port]`: '{raw}'"
        )));
    };
    let authority = host_port.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    if host.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "A `cluster_peers` entry has no host: '{raw}'"
        )));
    }
    if peer.starts_with("http://") {
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        if !loopback {
            return Err(ConfigError::Invalid(format!(
                "`cluster_peers` receive the control plane token, so use `https://` for peers that are not on loopback: '{raw}'"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
        assert!(
            Config::from_toml_str("cluster_peers = [\"https://node2.example:8553\"]\n").is_ok()
        );

        assert!(
            Config::from_toml_str("cluster_peers = [\"http://node2.example:8553\"]\n").is_err()
        );
        assert!(Config::from_toml_str("cluster_peers = [\"http://10.0.0.2\"]\n").is_err());
        assert!(Config::from_toml_str("cluster_peers = [\"node2.example\"]\n").is_err());
        assert!(Config::from_toml_str("cluster_peers = [\"https://\"]\n").is_err());
    }
}
