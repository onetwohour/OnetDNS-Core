//! Recursion keys: address families, split routing, and what recursion may answer.

use onetdns_core::bounded_map::MAX_CAPACITY;

use super::choices::{BackendKind, EcsMode};
use super::formats::normalized_dns_name;
use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    pub(super) fn check_recursion(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if !matches!(self.backend, BackendKind::Split)
            && (!self.local_a.is_empty()
                || !self.local_aaaa.is_empty()
                || !self.split_recurse.is_empty()
                || !self.split_forward.is_empty())
        {
            soft.push("`local_a`, `local_aaaa`, `split_recurse`, and `split_forward` work only with the split backend; set `backend = \"split\"` or remove those settings".into(),);
        }
        if !self.recurse_allow_answers.is_empty() && self.recurse_deny_answers.is_empty() {
            soft.push("`recurse_allow_answers` lists exceptions to `recurse_deny_answers`; the deny list is empty, so it has no effect".into());
        }
        if self.recurse_opportunistic_encryption && self.backend == BackendKind::Forward {
            soft.push(
                "`recurse_opportunistic_encryption` works only with recursive or split resolution; it has no effect with forwarding"
                    .into(),
            );
        }
        if self.ecs_mode == EcsMode::Send && self.backend == BackendKind::Recurse {
            soft.push(
                "`ecs_mode = \"send\"` works only with forward or split resolution; recursive queries carry no EDNS Client Subnet"
                    .into(),
            );
        }

        if !self.do_ip4 && !self.do_ip6 {
            return Err(ConfigError::Invalid(
                "With both do_ip4 and do_ip6 off, there is no address to send recursive queries from".into(),
            ));
        }
        if self.prefer_ip4 && self.prefer_ip6 {
            return Err(ConfigError::Invalid(
                "prefer_ip4 and prefer_ip6 cannot both be on".into(),
            ));
        }
        let mut split_names = std::collections::HashSet::new();
        for (key, names) in [
            ("split_recurse", &self.split_recurse),
            ("split_forward", &self.split_forward),
        ] {
            for name in names {
                let Some(normalized) = normalized_dns_name(name) else {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' in {key} is not a valid DNS name"
                    )));
                };
                if key == "split_recurse" {
                    split_names.insert(normalized);
                } else if split_names.contains(&normalized) {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' cannot be in both split_recurse and split_forward"
                    )));
                }
            }
        }
        if self.ns_cache_size > MAX_CAPACITY {
            return Err(ConfigError::Invalid(format!(
                "Set `ns_cache_size` to at most {MAX_CAPACITY}"
            )));
        }
        if self.use_caps_for_id && self.lowercase_outgoing {
            return Err(ConfigError::Invalid(
                "`use_caps_for_id` and `lowercase_outgoing` cannot both be on; turn off `use_caps_for_id` to send lowercase names".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::testing::saved_with_advisory;

    #[test]
    /// Such values pass validation, and the server then does not start.
    fn split_and_family_contradictions_are_rejected() {
        for text in [
            "do_ip4 = false\ndo_ip6 = false\n",
            "prefer_ip4 = true\nprefer_ip6 = true\n",
            "backend = \"split\"\nsplit_recurse = [\"bad name\"]\n",
            "backend = \"split\"\nsplit_recurse = [\"corp.example\"]\nsplit_forward = [\"Corp.Example.\"]\n",
            "backend = \"split\"\nlocal_a = [[\"host.lan\", \"192.0.2.1\"], [\"HOST.lan.\", \"192.0.2.2\"]]\n",
            "views = [{ name = \"lo\", clients = [\"127.0.0.1/32\"], local_a = [[\"bad..name\", \"192.0.2.1\"]] }]\n",
            "views = [{ name = \"lo\", clients = [\"127.0.0.1/32\"], local_aaaa = [[\"a b.lan\", \"2001:db8::1\"]] }]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "views = [{ name = \"lo\", clients = [\"127.0.0.1/32\"], local_a = [[\"host.lan\", \"192.0.2.1\"]] }]\n",
        )
        .expect("올바른 이름을 가진 뷰는 받아들인다");
    }

    #[test]
    fn rejects_unbounded_recursive_state_cache() {
        let mut config = Config::default();
        config.ns_cache_size = MAX_CAPACITY;
        assert!(config.validate().is_ok());
        config.ns_cache_size = MAX_CAPACITY + 1;
        assert!(config.validate().is_err());
    }

    #[test]
    /// The two cancel each other out.
    fn recursive_case_randomization_is_secure_by_default_and_exclusive() {
        let default = Config::default();
        assert!(default.use_caps_for_id);

        let conflicting = Config {
            lowercase_outgoing: true,
            ..default.clone()
        };
        assert!(conflicting.validate().is_err());

        let lowercase_only = Config {
            use_caps_for_id: false,
            lowercase_outgoing: true,
            ..default
        };
        assert!(lowercase_only.validate().is_ok());
    }

    #[test]
    fn opportunistic_encryption_is_off_by_default_and_noted_under_forwarding() {
        let mut config = Config::default();
        assert!(!config.recurse_opportunistic_encryption);

        config.recurse_opportunistic_encryption = true;
        assert!(config
            .advisories()
            .iter()
            .any(|advisory| advisory.contains("recurse_opportunistic_encryption")));

        config.backend = BackendKind::Recurse;
        assert!(config.validate().is_ok());
        assert!(config.advisories().is_empty());

        let parsed = Config::from_toml_str(
            "backend = \"recurse\"\nrecurse_opportunistic_encryption = true\n",
        )
        .unwrap();
        assert!(parsed.recurse_opportunistic_encryption);
        assert!(Config::from_toml_str("recurse_opportunistic_encryption = \"yes\"\n").is_err());
    }

    #[test]
    fn split_only_keys_are_rejected_outside_split_backend() {
        let err = Config::from_toml_str(
            "backend = \"forward\"\nupstreams = [\"1.1.1.1\"]\nlocal_a = [[\"router.lan\", \"192.168.1.1\"]]\n",
        )
        .expect("split에서만 쓰이는 항목이라도 저장은 할 수 있어야 합니다");
        assert!(err.advisories().iter().any(|line| line.contains("split")));

        assert!(saved_with_advisory(
            "backend = \"forward\"\nupstreams = [\"1.1.1.1\"]\nsplit_forward = [\"corp.example\"]\n",
        ));

        assert!(Config::from_toml_str(
            "backend = \"split\"\nupstreams = [\"1.1.1.1\"]\nlocal_a = [[\"router.lan\", \"192.168.1.1\"]]\n",
        )
        .is_ok());
    }

    #[test]
    /// Recursion builds its own queries, so the option never leaves this server.
    fn sending_a_client_subnet_is_flagged_under_recursion() {
        let send = "ecs_mode = \"send\"\necs_custom_ip = \"203.0.113.0\"\n";
        assert!(saved_with_advisory(&format!(
            "backend = \"recurse\"\n{send}"
        )));
        for backend in ["forward", "split"] {
            let cfg = Config::from_toml_str(&format!("backend = \"{backend}\"\n{send}")).unwrap();
            assert!(
                !cfg.advisories()
                    .iter()
                    .any(|line| line.contains("ecs_mode")),
                "{backend}"
            );
        }
    }
}
