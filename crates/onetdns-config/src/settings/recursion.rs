use std::net::IpAddr;

use onetdns_core::bounded_map::MAX_CAPACITY;

use crate::choices::{BackendKind, EcsMode};
use crate::error::ConfigError;
use crate::formats::normalized_dns_name;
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
        let is_asked = |root: &IpAddr| {
            if root.is_ipv6() {
                self.do_ip6
            } else {
                self.do_ip4
            }
        };
        if !self.root_hints.is_empty() && !self.root_hints.iter().any(is_asked) {
            return Err(ConfigError::Invalid(
                "Every address in root_hints is of a family that do_ip4 or do_ip6 turns off".into(),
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
#[path = "../../tests/unit/settings/recursion.rs"]
mod tests;
