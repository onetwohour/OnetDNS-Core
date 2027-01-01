use std::net::IpAddr;

use onetdns_core::mac::parse_mac;
use onetdns_core::BlockResponse;

use crate::choices::BlockResponseKind;
use crate::entries::LocalZoneKind;
use crate::error::ConfigError;
use crate::formats::{normalized_dns_name, valid_dns_name};
use crate::keys::Config;

impl Config {
    /// `acl_allow_ids` does not count: a MAC address allows no one.
    pub fn matches_by_mac(&self) -> bool {
        let names_mac = |id: &String| parse_mac(id).is_some();
        self.clients
            .iter()
            .any(|client| client.mac.iter().chain(&client.client_ids).any(names_mac))
            || self
                .views
                .iter()
                .any(|view| view.clients.iter().any(names_mac))
            || self.acl_deny_ids.iter().any(names_mac)
    }

    fn check_dynamic_records(&self) -> Result<(), ConfigError> {
        let mut records = std::collections::HashSet::new();
        for (index, record) in self.dynamic_records.iter().enumerate() {
            let key = crate::formats::configured_name_key(&record.name).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "dynamic_records[{index}].name is not a valid DNS name"
                ))
            })?;
            if !records.insert((key, record.qtype.as_str())) {
                return Err(ConfigError::Invalid(format!(
                    "dynamic_records[{index}] defines the same name and qtype twice"
                )));
            }
        }
        Ok(())
    }

    pub fn blocked_answer(&self) -> BlockResponse {
        match self.block_response {
            BlockResponseKind::Nxdomain => BlockResponse::NxDomain,
            BlockResponseKind::ZeroIp => BlockResponse::ZeroIp,
            BlockResponseKind::Refused => BlockResponse::Refused,
            BlockResponseKind::Custom => BlockResponse::Custom {
                v4: self.block_ipv4,
                v6: self.block_ipv6,
            },
        }
    }

    pub(super) fn check_filtering(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        self.check_dynamic_records()?;
        if self.block_response == BlockResponseKind::Custom
            && self.block_ipv4.is_none()
            && self.block_ipv6.is_none()
        {
            soft.push("With the custom block response, set `block_ipv4` or `block_ipv6`; until then blocked names are answered with NXDOMAIN".into(),);
        }

        for (key, urls) in [
            ("blocklist_urls", &self.blocklist_urls),
            ("rpz_urls", &self.rpz_urls),
        ] {
            if let Some(url) = urls.iter().find(|url| !valid_http_url(url)) {
                return Err(ConfigError::Invalid(format!(
                    "'{url}' in {key} must be an http:// or https:// URL"
                )));
            }
        }
        let mut local_names: Vec<(String, Vec<&String>)> = vec![
            (
                "local_a".into(),
                self.local_a.iter().map(|(name, _)| name).collect(),
            ),
            (
                "local_aaaa".into(),
                self.local_aaaa.iter().map(|(name, _)| name).collect(),
            ),
        ];
        for (index, view) in self.views.iter().enumerate() {
            local_names.push((
                format!("views[{index}].local_a"),
                view.local_a.iter().map(|(name, _)| name).collect(),
            ));
            local_names.push((
                format!("views[{index}].local_aaaa"),
                view.local_aaaa.iter().map(|(name, _)| name).collect(),
            ));
        }
        let mut zone_names = std::collections::HashSet::new();
        for (index, zone) in self.local_zones.iter().enumerate() {
            let normalized = if zone.name.trim() == "." {
                Some(String::new())
            } else {
                normalized_dns_name(&zone.name)
            };
            let Some(normalized) = normalized else {
                return Err(ConfigError::Invalid(format!(
                    "local_zones[{index}].name '{}' is not a valid DNS name",
                    zone.name
                )));
            };
            if !zone_names.insert(normalized) {
                return Err(ConfigError::Invalid(format!(
                    "Zone '{}' appears twice in local_zones; a zone can have only one kind",
                    zone.name
                )));
            }
            if !zone.records.is_empty()
                && !matches!(zone.kind, LocalZoneKind::Static | LocalZoneKind::Redirect)
            {
                return Err(ConfigError::Invalid(format!(
                    "local_zones[{index}].records is used only when kind is static or redirect"
                )));
            }
            zone.answers()
                .map_err(|error| ConfigError::Invalid(format!("local_zones[{index}].{error}")))?;
        }
        for (key, names) in local_names {
            let mut seen = std::collections::HashSet::new();
            for name in names {
                let Some(normalized) = normalized_dns_name(name) else {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' in {key} is not a valid DNS name"
                    )));
                };
                if !seen.insert(normalized) {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' appears twice in {key}"
                    )));
                }
            }
        }
        for (index, rewrite) in self.rewrites.iter().enumerate() {
            let answer = rewrite.answer.trim();
            if answer.parse::<IpAddr>().is_err() && !valid_dns_name(answer) {
                return Err(ConfigError::Invalid(format!(
                    "rewrites[{index}].answer needs an IP address or DNS name: '{answer}'"
                )));
            }
        }
        Ok(())
    }
}

fn valid_http_url(raw: &str) -> bool {
    let rest = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"));
    rest.and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
}

#[cfg(test)]
#[path = "../../tests/unit/settings/filtering.rs"]
mod tests;
