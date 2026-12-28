//! Filtering keys: block responses, lists, rewrites, and local answers.

use std::net::IpAddr;

use onetdns_core::mac::parse_mac;

use super::choices::BlockResponseKind;
use super::entries::LocalZoneKind;
use super::formats::{normalized_dns_name, valid_dns_name};
use super::load::ConfigError;
use crate::keys::Config;

pub const MAX_DYNAMIC_RECORD_VALUES: usize = 64;

impl Config {
    /// Whether a client profile, a view or `acl_deny_ids` names a device by MAC address, which the
    /// neighbor table or a DHCPv4 lease tells. `acl_allow_ids` does not count: a MAC address allows no one.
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
            let key = super::configured_name_key(&record.name).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "dynamic_records[{index}].name is not a valid DNS name"
                ))
            })?;
            if !records.insert((key, record.qtype.as_str())) {
                return Err(ConfigError::Invalid(format!(
                    "dynamic_records[{index}] defines the same name and qtype twice"
                )));
            }
            if record.values.len() > MAX_DYNAMIC_RECORD_VALUES {
                return Err(ConfigError::Invalid(format!(
                    "Dynamic record '{}' can have at most {MAX_DYNAMIC_RECORD_VALUES} values; {} are set",
                    record.name,
                    record.values.len()
                )));
            }
        }
        Ok(())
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

/// The downloader knows only http and https; anything else would be stored and then fail on
/// every refresh.
fn valid_http_url(raw: &str) -> bool {
    let rest = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"));
    rest.and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::entries::LocalAnswer;
    use crate::settings::testing::saved_with_advisory;

    #[test]
    /// A zone listed twice has no single action, and records outside static and redirect zones are
    /// used nowhere.
    fn ambiguous_or_unused_local_zone_values_are_rejected() {
        for text in [
            "local_zones = [{ name = \"corp.example\", kind = \"deny\" }, { name = \"Corp.Example.\", kind = \"transparent\" }]\n",
            "local_zones = [{ name = \"corp.example\", kind = \"deny\", records = [\"192.0.2.1\"] }]\n",
            "local_zones = [{ name = \"a.corp.example\", kind = \"transparent\", records = [\"192.0.2.1\"] }]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "local_zones = [{ name = \"corp.example\", kind = \"deny\" }, { name = \"api.corp.example\", kind = \"transparent\" }, { name = \".\", kind = \"refuse\" }]\n",
        )
        .expect("겹치는 영역과 루트 영역은 받아들인다");
        Config::from_toml_str(
            "backend = \"split\"\nsplit_recurse = [\"corp.example\"]\nsplit_forward = [\"public.example\"]\n",
        )
        .expect("겹치지 않는 분할 이름은 받아들인다");
    }

    #[test]
    /// Each kind a config names reads as that kind, and a name no kind has is refused rather than
    /// read as refuse.
    fn local_zone_kinds_read_as_named() {
        for (name, kind, records) in [
            ("refuse", LocalZoneKind::Refuse, ""),
            ("deny", LocalZoneKind::Deny, ""),
            (
                "static",
                LocalZoneKind::Static,
                ", records = [\"corp.example 192.0.2.1\"]",
            ),
            (
                "redirect",
                LocalZoneKind::Redirect,
                ", records = [\"192.0.2.1\"]",
            ),
            ("always_null", LocalZoneKind::AlwaysNull, ""),
            ("transparent", LocalZoneKind::Transparent, ""),
        ] {
            let text = format!(
                "local_zones = [{{ name = \"corp.example\", kind = \"{name}\"{records} }}]\n"
            );
            let cfg =
                Config::from_toml_str(&text).unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert_eq!(cfg.local_zones[0].kind, kind, "{name}");
        }
        let unknown = "local_zones = [{ name = \"corp.example\", kind = \"nxdomain\" }]\n";
        assert!(
            Config::from_toml_str(unknown).is_err(),
            "모르는 종류를 받아들였다"
        );
    }

    #[test]
    /// A bare value in static, or a name outside the zone, has no name to answer for. A name on a
    /// redirect value suggests per-name answers, but the whole zone gets the same one.
    fn static_and_redirect_records_follow_their_kind() {
        for text in [
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"192.0.2.1\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.other.example 192.0.2.1\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"xcorp.example 192.0.2.1\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.corp.example 192.0.2.1\", \"www.corp.example alias.example\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.corp.example a.example\", \"www.corp.example b.example\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"redirect\", records = [\"www.corp.example 192.0.2.1\"] }]
",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        let cfg = Config::from_toml_str(
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"corp.example 192.0.2.1\", \"WWW.corp.example. 192.0.2.2\", \"www.corp.example 2001:db8::2\", \"mail.corp.example www.corp.example\"] }]
",
        )
        .unwrap();
        assert_eq!(
            cfg.local_zones[0].answers().unwrap(),
            vec![
                (
                    "corp.example".to_string(),
                    LocalAnswer::Addresses(vec!["192.0.2.1".parse().unwrap()])
                ),
                (
                    "www.corp.example".to_string(),
                    LocalAnswer::Addresses(vec![
                        "192.0.2.2".parse().unwrap(),
                        "2001:db8::2".parse().unwrap()
                    ])
                ),
                (
                    "mail.corp.example".to_string(),
                    LocalAnswer::Alias("www.corp.example".to_string())
                ),
            ]
        );
        let root = Config::from_toml_str(
            "local_zones = [{ name = \".\", kind = \"static\", records = [\"router.lan 192.0.2.9\"] }]
",
        )
        .unwrap();
        assert_eq!(root.local_zones[0].answers().unwrap()[0].0, "router.lan");
    }

    #[test]
    /// Unreachable URLs, port 0 and rewrite answers that are not names would show up only as
    /// failure logs or broken answers after start.
    fn unusable_urls_ports_and_rewrite_answers_are_rejected() {
        for text in [
            "blocklist_urls = [\"ftp://x/y\"]
",
            "rpz_urls = [\"notaurl\"]
",
            "rpz_urls = [\"https:///path\"]
",
            "cachedb_redis_port = 0
",
            "[[rewrites]]
domain = \"rw.example\"
answer = \"not valid answer!!\"
",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "blocklist_urls = [\"https://lists.example/a.txt\"]
rpz_urls = [\"http://rpz.example\"]
[[rewrites]]
domain = \"rw.example\"
answer = \"target.example\"
",
        )
        .expect("쓸 수 있는 값은 받아들인다");
    }

    #[test]
    fn a_client_mac_that_is_not_an_address_is_refused() {
        for mac in ["aa:bb:cc:dd:ee:0f", "AA-BB-CC-DD-EE-0F"] {
            let toml = format!("[[clients]]\nname = \"tv\"\nmac = [\"{mac}\"]\n");
            let cfg = Config::from_toml_str(&toml).expect("하드웨어 주소는 받아들여야 합니다");
            assert!(cfg.advisories().is_empty(), "{mac}: {:?}", cfg.advisories());
        }
        for mac in ["aabb.ccdd.eeff", "aabbccddeeff", "aa:bb:cc:dd:ee"] {
            let toml = format!("[[clients]]\nname = \"tv\"\nmac = [\"{mac}\"]\n");
            assert!(
                Config::from_toml_str(&toml).is_err(),
                "어떤 장치와도 맞지 않는 주소는 거부해야 합니다: {mac}"
            );
        }
    }

    #[test]
    fn a_client_list_entry_that_names_no_domain_is_refused() {
        let cfg = Config::from_toml_str(
            "[[clients]]\nname = \"kids\"\n\
             block = [\"ads.example\", \"||spy.example^\", \"*.track.example\"]\n\
             allow = [\"ok.example\", \"@@||ok.example^\"]\n",
        )
        .expect("도메인과 규칙 표기는 받아들여야 합니다");
        assert!(cfg.advisories().is_empty(), "{:?}", cfg.advisories());
        for (key, entry) in [
            ("block", "/ads/"),
            ("block", "@@||ok.example^"),
            ("allow", "@@/ok/"),
        ] {
            let toml = format!("[[clients]]\nname = \"kids\"\n{key} = [\"{entry}\"]\n");
            assert!(
                Config::from_toml_str(&toml).is_err(),
                "아무 도메인도 가리키지 않는 항목은 거부해야 합니다: {key} = {entry}"
            );
        }
    }

    #[test]
    fn custom_block_requires_ip() {
        let toml = r#"block_response = "custom""#;
        assert!(saved_with_advisory(toml));
        let toml = "block_response = \"custom\"\nblock_ipv4 = \"0.0.0.0\"\n";
        assert!(Config::from_toml_str(toml).is_ok());
    }

    #[test]
    /// The chain matches names without case or a trailing dot, so a config with the same name
    /// twice would pass here and fail when the chain is built.
    fn a_name_answered_twice_is_refused() {
        let dynamic = |second: &str| {
            Config::from_toml_str(&format!(
                "dynamic_records = [{{ name = \"pool.example\", values = [\"192.0.2.1\"] }}, {second}]\n"
            ))
        };
        assert!(
            dynamic("{ name = \"POOL.example.\", qtype = \"A\", values = [\"192.0.2.2\"] }")
                .is_err(),
            "같은 이름과 유형의 동적 레코드를 받았습니다"
        );
        assert!(dynamic(
            "{ name = \"pool.example\", qtype = \"AAAA\", values = [\"2001:db8::1\"] }"
        )
        .is_ok());

        let stub = |second: &str| {
            Config::from_toml_str(&format!(
                "stub_zones = [{{ suffix = \"corp.example\", servers = [\"192.0.2.1\"] }}, {{ suffix = \"{second}\", servers = [\"192.0.2.2\"] }}]\n"
            ))
        };
        assert!(
            stub("CORP.example.").is_err(),
            "같은 stub 접미사를 받았습니다"
        );
        assert!(stub("lab.corp.example").is_ok());
    }
}
