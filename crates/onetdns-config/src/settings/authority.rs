//! Authority keys: zones and their stores, transfers, NOTIFY, TSIG, and dynamic updates.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;

use super::entries::SecondaryZone;
use super::formats::{valid_base64_secret, valid_dns_name};
use super::invalid;
use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    /// Without a zone source the authority layer is not added, so zones added through the control
    /// API would not answer.
    pub fn has_zone_sources(&self) -> bool {
        !self.zones.is_empty()
            || self.zones_dir.is_some()
            || !self.secondary.is_empty()
            || !self.catalog.is_empty()
            || self.zones_db.is_some()
            || self.zones_etcd.is_some()
            || self.zones_postgres.is_some()
            || self.zones_mysql.is_some()
            || self.zones_lmdb.is_some()
    }

    pub(super) fn check_authority(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        self.check_zone_stores()?;
        if let Some(name) = &self.catalog_serve {
            if !valid_dns_name(name) {
                return invalid(format!("catalog_serve needs a valid DNS name: {name:?}"));
            }
        }
        let tsig_keys = self.check_tsig_keys(soft)?;
        self.check_update_policy(&tsig_keys)?;
        if self.zonemd_reject_absence && !self.zonemd_check {
            return invalid(
                "zonemd_reject_absence can be turned on only while zonemd_check is on; turn on zonemd_check first"
                    .into(),
            );
        }
        self.check_notify_targets(&tsig_keys)?;
        self.check_zones(&tsig_keys, soft)
    }

    /// Values the zone stores would refuse only when they load the zones.
    fn check_zone_stores(&self) -> Result<(), ConfigError> {
        // Table names go into queries as written, so they take only the characters the store
        // accepts.
        for (key, table) in [
            ("zones_db_table", &self.zones_db_table),
            ("zones_sql_table", &self.zones_sql_table),
        ] {
            if table.is_empty()
                || !table
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            {
                return invalid(format!(
                    "{key} needs a table name made of letters, digits, underscores, and dots: {table:?}"
                ));
            }
        }
        if self.zones_etcd_prefix.is_empty() {
            return invalid(
                "zones_etcd_prefix cannot be empty; an empty prefix would read every etcd key as a zone"
                    .into(),
            );
        }
        if self
            .zones_lmdb
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return invalid("zones_lmdb cannot be an empty path".into());
        }
        if self.zones_etcd_user.is_some() != self.zones_etcd_password.is_some() {
            return invalid("Set both zones_etcd_user and zones_etcd_password, or neither".into());
        }
        if let Some(endpoint) = &self.zones_etcd {
            if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
                return invalid("zones_etcd must be an http:// or https:// endpoint".into());
            }
            if endpoint.starts_with("https://") && self.zones_etcd_ca.is_none() {
                return invalid(
                    "An https zones_etcd needs a CA PEM file in zones_etcd_ca; etcd connections do not use the system trust store"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Checks the `[[tsig_keys]]` entries, and returns their names as other keys refer to them.
    fn check_tsig_keys(&self, soft: &mut Vec<String>) -> Result<HashSet<String>, ConfigError> {
        let mut names = HashSet::new();
        for key in &self.tsig_keys {
            if key.name.trim().is_empty() || !valid_base64_secret(&key.secret, 16) {
                return Err(ConfigError::Invalid(
                    "A [[tsig_keys]] entry needs a name and a valid Base64 secret of at least 16 bytes"
                        .into(),
                ));
            }
            let name = tsig_key_name(&key.name);
            if !names.insert(name.clone()) {
                return Err(ConfigError::Invalid(format!(
                    "The same TSIG key name is set twice: {name}"
                )));
            }
        }
        if self.xfr_tsig_required && self.tsig_keys.is_empty() {
            soft.push(
                "xfr_tsig_required is on but there are no [[tsig_keys]], so every zone transfer request is refused; set at least one [[tsig_keys]] entry to allow transfers"
                    .into(),
            );
        }
        if self.update_tsig_required && self.tsig_keys.is_empty() {
            soft.push(
                "update_tsig_required is on but there are no [[tsig_keys]], so every dynamic update request is refused; set at least one [[tsig_keys]] entry to allow updates"
                    .into(),
            );
        }
        Ok(names)
    }

    fn check_update_policy(&self, tsig_keys: &HashSet<String>) -> Result<(), ConfigError> {
        for (index, rule) in self.update_policy.iter().enumerate() {
            let identity = tsig_key_name(&rule.identity);
            if identity != "*" && !tsig_keys.contains(&identity) {
                return invalid(format!(
                    "update_policy[{index}] identity '{}' is not in [[tsig_keys]]",
                    rule.identity
                ));
            }
            validate_update_policy_values(
                index,
                &rule.action,
                &rule.identity,
                &rule.name,
                rule.types.iter().map(String::as_str),
            )?;
        }
        Ok(())
    }

    fn check_notify_targets(&self, tsig_keys: &HashSet<String>) -> Result<(), ConfigError> {
        let mut addresses = HashSet::new();
        for target in &self.notify {
            if target.address.port() == 0 {
                return invalid("A notify target port cannot be 0".into());
            }
            self.reject_loop("NOTIFY target", target.address)?;
            if !addresses.insert(target.address) {
                return invalid(format!(
                    "The same NOTIFY target is set twice: {}",
                    target.address
                ));
            }
            if let Some(key) = &target.tsig_key {
                let key = tsig_key_name(key);
                if !tsig_keys.contains(&key) {
                    return invalid(format!(
                        "TSIG key '{key}' given for NOTIFY target '{}' is not in `[[tsig_keys]]`",
                        target.address
                    ));
                }
            }
        }
        Ok(())
    }

    /// Each zone name and zone file is used once across `zones`, `secondary`, and `catalog`.
    fn check_zones(
        &self,
        tsig_keys: &HashSet<String>,
        soft: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        let mut claims = ZoneClaims::default();
        for zone in &self.zones {
            if zone.origin.trim().is_empty() {
                return invalid("Enter the DNS zone name (`origin`) in the `zones` entry".into());
            }
            if !zone.dnssec_algorithm.is_empty()
                && !matches!(
                    zone.dnssec_algorithm.as_str(),
                    "ecdsap256" | "ed25519" | "mldsa44"
                )
            {
                return invalid(format!(
                    "`dnssec_algorithm` for DNS zone '{}' must be `ecdsap256`, `ed25519` or `mldsa44`; got: {}",
                    zone.origin, zone.dnssec_algorithm
                ));
            }
            if zone.dnssec_nsec3_iterations != 0 {
                soft.push(format!(
                    "Set `dnssec_nsec3_iterations` for DNS zone '{}' to 0 per RFC 9276",
                    zone.origin
                ));
            }
            claims.claim("zones", &zone.origin, zone.file.as_ref())?;
        }
        for (kind, zones) in [("secondary", &self.secondary), ("catalog", &self.catalog)] {
            for zone in zones {
                self.check_transferred_zone(kind, zone, tsig_keys, &mut claims)?;
            }
        }
        // The published catalog would replace the configured zone of the same name.
        if let Some(served) = &self.catalog_serve {
            let served = zone_origin(served);
            if let Some(kind) = claims.origins.get(&served) {
                return invalid(format!(
                    "Zone {served} is set both in {kind} and in catalog_serve"
                ));
            }
        }
        Ok(())
    }

    /// A `secondary` or `catalog` entry needs a primary that is not this server.
    fn check_transferred_zone(
        &self,
        kind: &'static str,
        zone: &SecondaryZone,
        tsig_keys: &HashSet<String>,
        claims: &mut ZoneClaims,
    ) -> Result<(), ConfigError> {
        if zone.origin.trim().is_empty() {
            return invalid(format!(
                "Enter the zone name (`origin`) in the {kind} zone entry"
            ));
        }
        // The refresh task reads the name with this parser.
        if onetdns_proto::Name::from_str(&zone.origin).is_err() {
            return invalid(format!(
                "The {kind} zone name '{}' is not a valid DNS name",
                zone.origin
            ));
        }
        if kind == "catalog" && zone.file.is_some() {
            return invalid("Catalog zones cannot use the secondary zone file cache".into());
        }
        let origin = claims.claim(kind, &zone.origin, zone.file.as_ref())?;
        let Some(primary) = zone.primary else {
            return invalid(format!(
                "Set the primary DNS server (`primary`) for {kind} zone '{origin}'"
            ));
        };
        let port = zone.primary_port.unwrap_or(53);
        if port == 0 {
            return invalid(format!(
                "The primary DNS server port (`primary_port`) of {kind} zone '{origin}' cannot be 0"
            ));
        }
        self.reject_loop(
            &format!("{kind} '{origin}' primary"),
            SocketAddr::new(primary, port),
        )?;
        if let Some(key) = &zone.tsig_key {
            let key = tsig_key_name(key);
            if !tsig_keys.contains(&key) {
                return invalid(format!(
                    "TSIG key '{key}' given for {kind} zone '{origin}' is not in `[[tsig_keys]]`"
                ));
            }
        }
        Ok(())
    }
}

/// The zone names and files the entries checked so far use.
#[derive(Default)]
struct ZoneClaims {
    /// The key that sets each zone name.
    origins: HashMap<String, &'static str>,
    /// The zone that uses each file.
    files: HashMap<PathBuf, String>,
}

impl ZoneClaims {
    /// Claims the zone name and its file for `kind`, and returns the name as zones are matched.
    fn claim(
        &mut self,
        kind: &'static str,
        origin: &str,
        file: Option<&PathBuf>,
    ) -> Result<String, ConfigError> {
        let origin = zone_origin(origin);
        if let Some(path) = file {
            if let Some(previous) = self.files.insert(path.clone(), origin.clone()) {
                return Err(ConfigError::Invalid(format!(
                    "Zones {previous} and {origin} use the same file: {}",
                    path.display()
                )));
            }
        }
        let message = match self.origins.insert(origin.clone(), kind) {
            None => return Ok(origin),
            Some(previous) if previous != kind => {
                format!("Zone {origin} is set both in {previous} and in {kind}")
            }
            Some(_) if kind == "zones" => {
                format!("The same authoritative DNS zone is set twice: {origin}")
            }
            Some(_) => format!("The same {kind} zone is set twice: {origin}"),
        };
        Err(ConfigError::Invalid(message))
    }
}

/// A zone name as zones are matched: lowercase, without the final dot, and `.` for the root.
fn zone_origin(origin: &str) -> String {
    let origin = origin.trim().trim_end_matches('.').to_ascii_lowercase();
    if origin.is_empty() {
        ".".to_string()
    } else {
        origin
    }
}

/// A TSIG key name as other keys refer to it: lowercase and without the final dot.
fn tsig_key_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(super) fn validate_update_policy_values<'a>(
    index: usize,
    action: &str,
    identity: &str,
    name: &str,
    types: impl IntoIterator<Item = &'a str>,
) -> Result<(), ConfigError> {
    if !matches!(action, "grant" | "deny") {
        return Err(ConfigError::Invalid(format!(
            "Set `update_policy[{index}].action` to exactly `grant` or `deny`"
        )));
    }
    if identity.is_empty()
        || identity != identity.trim()
        || (identity != "*" && identity.contains('*'))
    {
        return Err(ConfigError::Invalid(format!(
            "Set `update_policy[{index}].identity` to an exact TSIG name or `*`"
        )));
    }
    let name_valid = if name == "*" {
        true
    } else if let Some(suffix) = name.strip_prefix("*.") {
        !suffix.is_empty() && !suffix.starts_with('.') && !suffix.contains('*')
    } else {
        !name.starts_with('.') && !name.contains('*')
    };
    if name.is_empty() || name != name.trim() || !name_valid {
        return Err(ConfigError::Invalid(format!(
            "Set `update_policy[{index}].name` to an exact DNS name, `*.subdomain`, or `*`"
        )));
    }
    for (item, rtype) in types.into_iter().enumerate() {
        if parse_update_rtype(rtype).is_none() {
            return Err(ConfigError::Invalid(format!(
                "`update_policy[{index}].types[{item}]` has a DNS record type that is not allowed: '{rtype}'"
            )));
        }
    }
    Ok(())
}

/// A mnemonic spelled exactly as registered, or a decimal number.
pub fn parse_update_rtype(raw: &str) -> Option<u16> {
    let code = match onetdns_proto::RecordType::from_name(raw) {
        Some(rtype) if rtype.name() == raw => rtype.0,
        _ => {
            let code = raw.parse::<u16>().ok()?;
            if code.to_string() != raw {
                return None;
            }
            code
        }
    };
    (!matches!(code, 0 | 41 | 249..=254)).then_some(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::entries::SecondaryZone;
    use crate::settings::testing::saved_with_advisory;

    #[test]
    fn tsig_secret_is_shared_and_redacted() {
        let secret = "MDEyMzQ1Njc4OWFiY2RlZg==";
        let config = Config::from_toml_str(&format!(
            "[[tsig_keys]]\nname = \"transfer.example\"\nsecret = \"{secret}\"\n"
        ))
        .unwrap();
        let cloned = config.clone();
        assert_eq!(
            config.tsig_keys[0].secret.as_ptr(),
            cloned.tsig_keys[0].secret.as_ptr()
        );
        assert!(!format!("{:?}", config.tsig_keys[0]).contains(secret));
    }

    #[test]
    fn a_config_without_zone_sources_is_not_an_authority_server() {
        let mut cfg = Config::default();
        assert!(
            !cfg.has_zone_sources(),
            "영역 원본이 없는데 권한 서버로 판정함"
        );
        cfg.zones_dir = Some(PathBuf::from("zones"));
        assert!(
            cfg.has_zone_sources(),
            "zones_dir를 영역 원본으로 세지 않음"
        );
    }

    #[test]
    /// Such values pass validation and then fail on every zone load, or stay as rules matching no
    /// request.
    fn unusable_authority_values_are_rejected() {
        for text in [
            "zones_db_table = \"\"\n",
            "zones_sql_table = \"bad;drop\"\n",
            "zones_etcd_prefix = \"\"\n",
            "zones_lmdb = \"\"\n",
            "zones_etcd = \"http://127.0.0.1:2379\"\nzones_etcd_user = \"u\"\n",
            "zones_etcd = \"http://127.0.0.1:2379\"\nzones_etcd_password = \"p\"\n",
            "catalog_serve = \"bad..name\"\n",
            "zones_etcd = \"https://127.0.0.1:2379\"\n",
            "zonemd_reject_absence = true\n",
            "[[tsig_keys]]\nname = \"k1.\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n[[tsig_keys]]\nname = \"K1\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n",
            "[[update_policy]]\naction = \"grant\"\nidentity = \"nokey.\"\nname = \"*\"\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "zones_sql_table = \"dns.zones\"\ncatalog_serve = \"catalog.example\"\n[[tsig_keys]]\nname = \"k1.\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n[[update_policy]]\naction = \"grant\"\nidentity = \"K1\"\nname = \"*\"\n",
        )
        .expect("쓸 수 있는 값은 받아들인다");
    }

    #[test]
    fn secondary_configuration_rejects_loops_duplicates_and_unknown_tsig() {
        let mut looped = Config::default();
        let listener = looped.listen[0];
        looped.secondary.push(SecondaryZone {
            origin: "loop.test".into(),
            file: None,
            primary: Some(listener.ip()),
            primary_port: Some(listener.port()),
            tsig_key: None,
        });
        assert!(looped.validate().is_err());

        let mut duplicate = Config::default();
        duplicate.secondary.extend([
            SecondaryZone {
                origin: "duplicate.test.".into(),
                file: None,
                primary: Some("192.0.2.1".parse().unwrap()),
                primary_port: Some(53),
                tsig_key: None,
            },
            SecondaryZone {
                origin: "DUPLICATE.TEST".into(),
                file: None,
                primary: Some("192.0.2.2".parse().unwrap()),
                primary_port: Some(53),
                tsig_key: None,
            },
        ]);
        assert!(duplicate.validate().is_err());

        let mut unknown_key = Config::default();
        unknown_key.secondary.push(SecondaryZone {
            origin: "signed.test".into(),
            file: None,
            primary: Some("192.0.2.1".parse().unwrap()),
            primary_port: Some(53),
            tsig_key: Some("missing-key".into()),
        });
        assert!(unknown_key.validate().is_err());

        let cached = Config::from_toml_str(
            "secondary = [{ origin = \"cached.test\", primary = \"192.0.2.1\", file = \"cached.test.zone\" }]\n",
        )
        .unwrap();
        assert_eq!(
            cached.secondary[0].file.as_deref(),
            Some(std::path::Path::new("cached.test.zone"))
        );
    }

    #[test]
    fn a_transferred_zone_name_must_be_a_dns_name() {
        for kind in ["secondary", "catalog"] {
            for origin in ["a..test", &"x".repeat(64)] {
                let text =
                    format!("{kind} = [{{ origin = \"{origin}\", primary = \"192.0.2.1\" }}]\n");
                assert!(Config::from_toml_str(&text).is_err(), "{text}");
            }
        }
    }

    #[test]
    /// The published catalog would replace the configured zone and lose its records.
    fn catalog_serve_needs_a_name_no_configured_zone_has() {
        for (table, kind) in [
            (
                "zones = [{ origin = \"Cat.Test.\", file = \"cat.zone\" }]",
                "zones",
            ),
            (
                "secondary = [{ origin = \"cat.test\", primary = \"192.0.2.1\" }]",
                "secondary",
            ),
            (
                "catalog = [{ origin = \"cat.test\", primary = \"192.0.2.1\" }]",
                "catalog",
            ),
        ] {
            assert!(
                Config::from_toml_str(&format!("catalog_serve = \"cat.test\"\n{table}\n")).is_err(),
                "{kind} 에 있는 이름으로 카탈로그를 게시하게 두었습니다"
            );
        }
        assert!(Config::from_toml_str(
            "catalog_serve = \"cat.test\"\nzones = [{ origin = \"a.cat.test\", file = \"a.zone\" }]\n"
        )
        .is_ok());
    }

    #[test]
    fn notify_targets_require_explicit_endpoint_and_known_tsig_identity() {
        let configured = Config::from_toml_str(concat!(
            "notify = [{ address = \"127.0.0.1:5353\", tsig_key = \"notify-key\" }]\n",
            "[[tsig_keys]]\n",
            "name = \"notify-key\"\n",
            "secret = \"MDEyMzQ1Njc4OWFiY2RlZg==\"\n",
        ))
        .expect("NOTIFY endpoint와 TSIG identity");
        assert_eq!(configured.notify.len(), 1);
        assert_eq!(
            configured.notify[0].address,
            "127.0.0.1:5353".parse().unwrap()
        );
        assert_eq!(configured.notify[0].tsig_key.as_deref(), Some("notify-key"));

        assert!(Config::from_toml_str("notify = [{ address = \"127.0.0.1:0\" }]\n").is_err());
        assert!(Config::from_toml_str(
            "notify = [{ address = \"127.0.0.1:5353\", tsig_key = \"missing\" }]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:5353\"]\nnotify = [{ address = \"127.0.0.1:5353\" }]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "notify = [{ address = \"192.0.2.1:53\" }, { address = \"192.0.2.1:53\" }]\n"
        )
        .is_err());
        assert!(
            Config::from_toml_str("notify = [\"127.0.0.1\"]\n").is_err(),
            "배포 전 설정이므로 주소-only 레거시 문법은 제거"
        );
    }

    #[test]
    fn zone_signing_algorithm_accepts_only_known_names() {
        let zone = |extra: &str| {
            format!("zones = [{{ origin = \"example.test\", dnssec_sign = true{extra} }}]\n")
        };
        assert!(Config::from_toml_str(&zone("")).is_ok(), "비우면 기본값");
        assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"ecdsap256\"")).is_ok());
        assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"ed25519\"")).is_ok());
        assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"mldsa44\"")).is_ok());
        assert!(
            Config::from_toml_str(&zone(", dnssec_algorithm = \"rsasha256\"")).is_err(),
            "지원하지 않는 알고리즘은 거부해야 합니다"
        );
        assert!(
            Config::from_toml_str(&zone(", dnssec_algorithm = 13")).is_err(),
            "문자열이 아니면 거부해야 합니다"
        );
    }

    #[test]
    /// Higher counts burn validator CPU.
    fn authoritative_nsec3_iterations_must_be_zero() {
        assert!(saved_with_advisory(
            "zones = [{ origin = \"example.\", dnssec_nsec3 = true, dnssec_nsec3_iterations = 1 }]\n"
        ));
        assert!(Config::from_toml_str(
            "zones = [{ origin = \"example.\", dnssec_nsec3 = true, dnssec_nsec3_iterations = 0 }]\n"
        )
        .is_ok());
    }

    #[test]
    fn zone_backend_keys_parse_and_validate() {
        let toml = concat!(
            "zones_db = \"zones.db\"
",
            "zones_db_table = \"my_zones\"
",
            "zones_etcd = \"http://127.0.0.1:2379\"
",
            "zones_etcd_prefix = \"/dns/zones/\"
",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(
            cfg.zones_db.as_deref(),
            Some(std::path::Path::new("zones.db"))
        );
        assert_eq!(cfg.zones_db_table, "my_zones");
        assert_eq!(cfg.zones_etcd.as_deref(), Some("http://127.0.0.1:2379"));
        assert_eq!(cfg.zones_etcd_prefix, "/dns/zones/");

        let d = Config::default();
        assert_eq!(d.zones_db_table, "zones");
        assert_eq!(d.zones_etcd_prefix, "/onetdns/zones/");

        let https = concat!(
            "zones_etcd = \"https://etcd.example:2379\"
",
            "zones_etcd_ca = \"etcd-ca.pem\"
",
            "zones_etcd_user = \"root\"
",
            "zones_etcd_password = \"hunter2\"
",
        );
        let c = Config::from_toml_str(https).unwrap();
        assert_eq!(
            c.zones_etcd_ca.as_deref(),
            Some(std::path::Path::new("etcd-ca.pem"))
        );
        assert_eq!(c.zones_etcd_user.as_deref(), Some("root"));

        let ej = c.effective_json();
        assert!(!ej.contains("hunter2"), "etcd 비밀번호 마스킹");
        assert!(ej.contains("\"zones_etcd_auth\":true"));
        assert!(Config::from_toml_str("zones_etcd = \"https://x:2379\"\n").is_err());
    }
}
