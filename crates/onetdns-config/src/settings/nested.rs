//! Checks the fields of each table-array entry before it is read.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use onetdns_core::mac::parse_mac;
use onetdns_core::IpNet;

use super::authority::validate_update_policy_values;
use super::entries::{garr, listed_domain, LocalZoneKind, WhenDown};
use super::formats::{
    parse_hhmm_checked, valid_client_id, valid_qtype, validate_optional_time_pair,
    TOKEN_IDENTITY_HINT,
};
use super::load::ConfigError;
use super::upstream::valid_upstream_spec;
use crate::toml::Value;

type Check = fn(&Entry) -> Result<(), ConfigError>;

const SECONDARY_FIELDS: &[&str] = &["origin", "file", "primary", "primary_port", "tsig_key"];

/// Each table array, the keys its entries may hold, and the check each entry must pass.
const TABLE_ARRAYS: &[(&str, &[&str], Check)] = &[
    (
        "clients",
        &[
            "name",
            "ids",
            "client_ids",
            "mac",
            "tags",
            "block",
            "allow",
            "disable_filtering",
            "safe_search",
            "blocked_services",
            "upstreams",
            "ignore_querylog",
            "ignore_stats",
        ],
        check_client,
    ),
    (
        "dynamic_records",
        &[
            "name",
            "qtype",
            "mode",
            "values",
            "ttl",
            "probe_port",
            "when_down",
        ],
        check_dynamic_record,
    ),
    (
        "local_zones",
        &["name", "kind", "records"],
        check_local_zone,
    ),
    (
        "policy",
        &[
            "action", "clients", "suffixes", "qtypes", "rewrite", "days", "start", "end",
        ],
        check_policy,
    ),
    ("ohttp_relays", &["path", "gateway"], check_ohttp_relay),
    ("rewrites", &["domain", "answer"], check_rewrite),
    ("secondary", SECONDARY_FIELDS, check_secondary),
    ("notify", &["address", "tsig_key"], check_notify),
    (
        "service_schedule",
        &["days", "start", "end"],
        check_service_window,
    ),
    ("stub_zones", &["suffix", "servers"], check_stub_zone),
    ("tsig_keys", &["name", "secret"], check_tsig_key),
    (
        "update_policy",
        &["action", "identity", "name", "types"],
        check_update_rule,
    ),
    ("users", &["name", "password_hash", "role"], check_user),
    (
        "views",
        &["name", "clients", "local_a", "local_aaaa"],
        check_view,
    ),
    (
        "zones",
        &[
            "origin",
            "file",
            "dnssec_sign",
            "dnssec_algorithm",
            "dnssec_key",
            "dnssec_ksk",
            "dnssec_key_next",
            "dnssec_nsec3",
            "dnssec_nsec3_iterations",
        ],
        check_zone,
    ),
    ("catalog", SECONDARY_FIELDS, check_secondary),
];

pub(super) fn validate_nested_config(root: &Value) -> Result<(), ConfigError> {
    for &(array, fields, check) in TABLE_ARRAYS {
        for (index, table) in garr(root, array).iter().enumerate() {
            let entry = Entry {
                array,
                index,
                table,
            };
            entry.only(fields)?;
            check(&entry)?;
        }
    }
    Ok(())
}

fn check_client(entry: &Entry) -> Result<(), ConfigError> {
    let name = entry.required_str("name")?;
    // The management API trims the name it is asked for, so " a" would be found as "a".
    if name.trim() != name {
        return Err(ConfigError::Invalid(format!(
            "{entry}.name must not begin or end with whitespace"
        )));
    }
    for field in [
        "client_ids",
        "mac",
        "tags",
        "block",
        "allow",
        "blocked_services",
        "upstreams",
    ] {
        entry.strings(field, false)?;
    }
    entry.parsed::<IpNet>("ids", "CIDR (for example 192.168.0.0/24)", false)?;
    entry.each("client_ids", TOKEN_IDENTITY_HINT, false, valid_client_id)?;
    entry.each(
        "mac",
        "an address like aa:bb:cc:dd:ee:ff or aa-bb-cc-dd-ee-ff",
        false,
        |raw| parse_mac(raw).is_some(),
    )?;
    entry.each("block", "a domain name or a ||name^ rule", false, |raw| {
        listed_domain(raw, false).is_some()
    })?;
    entry.each(
        "allow",
        "a domain name, a ||name^ rule or an @@||name^ rule",
        false,
        |raw| listed_domain(raw, true).is_some(),
    )?;
    for field in [
        "disable_filtering",
        "safe_search",
        "ignore_querylog",
        "ignore_stats",
    ] {
        entry.bool(field)?;
    }
    let upstreams = entry.array("upstreams", false)?.unwrap_or_default();
    for (item, value) in upstreams.iter().enumerate() {
        if let Some(raw) = value.as_str() {
            check_upstream(entry, "upstreams", item, raw)?;
        }
    }
    Ok(())
}

fn check_policy(entry: &Entry) -> Result<(), ConfigError> {
    let action = entry.required_str("action")?;
    if !matches!(action, "block" | "allow" | "refuse" | "rewrite") {
        return Err(ConfigError::Invalid(format!(
            "Set `{entry}.action` to one of `block`, `allow`, `refuse`, or `rewrite`"
        )));
    }
    if action == "rewrite" && entry.required_str("rewrite")?.parse::<Ipv4Addr>().is_err() {
        return Err(ConfigError::Invalid(format!(
            "Set `{entry}.rewrite` to a valid IPv4 address"
        )));
    }
    entry.parsed::<IpNet>("clients", "CIDR", true)?;
    entry.strings("suffixes", true)?;
    let qtypes = entry.array("qtypes", true)?.unwrap_or_default();
    for (item, value) in qtypes.iter().enumerate() {
        let Some(raw) = value.as_str() else {
            return Err(ConfigError::Invalid(format!(
                "`{entry}.qtypes[{item}]` must be a DNS record type written as a string"
            )));
        };
        if !valid_qtype(raw) {
            return Err(ConfigError::Invalid(format!(
                "`{entry}.qtypes[{item}]` has an unknown DNS record type: '{raw}'"
            )));
        }
    }
    let days = entry.array("days", true)?.unwrap_or_default();
    for (item, value) in days.iter().enumerate() {
        let Some(raw) = value.as_str() else {
            return Err(ConfigError::Invalid(format!(
                "`{entry}.days[{item}]` must be a day of the week written as a string"
            )));
        };
        if !valid_day(raw) {
            return Err(ConfigError::Invalid(format!(
                "`{entry}.days[{item}]` has an unknown day of the week: '{raw}'"
            )));
        }
    }
    validate_optional_time_pair(entry.table, entry.array, entry.index)
}

fn check_update_rule(entry: &Entry) -> Result<(), ConfigError> {
    let action = entry.required_str("action")?;
    let identity = entry.required_str("identity")?;
    let name = entry.required_str("name")?;
    let types = entry
        .array("types", true)?
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(item, value)| {
            value.as_str().ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "`{entry}.types[{item}]` must be a DNS record type written as a string"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_update_policy_values(entry.index, action, identity, name, types)
}

fn check_user(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("name")?;
    entry.required_str("password_hash")?;
    if !matches!(entry.required_str("role")?, "admin" | "readonly") {
        return Err(ConfigError::Invalid(format!(
            "Set {entry}.role to exactly `admin` or `readonly`"
        )));
    }
    Ok(())
}

fn check_view(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("name")?;
    if entry.strings("clients", true)?.is_none() {
        return Err(ConfigError::Invalid(format!(
            "{entry}.clients needs at least one target"
        )));
    }
    entry.each("clients", TOKEN_IDENTITY_HINT, false, valid_client_id)?;
    entry.named_ips::<Ipv4Addr>("local_a", "IPv4")?;
    entry.named_ips::<Ipv6Addr>("local_aaaa", "IPv6")
}

fn check_rewrite(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("domain")?;
    entry.required_str("answer")?;
    Ok(())
}

fn check_local_zone(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("name")?;
    let kind = entry.str("kind")?.unwrap_or("refuse");
    let Some(kind) = LocalZoneKind::parse(kind) else {
        return Err(ConfigError::Invalid(format!(
            "{entry}.kind has an unknown value: '{kind}'"
        )));
    };
    let records_required = matches!(kind, LocalZoneKind::Static | LocalZoneKind::Redirect);
    if entry.strings("records", records_required)?.is_none() && records_required {
        return Err(ConfigError::Invalid(format!(
            "{entry}.records needs at least one answer value"
        )));
    }
    Ok(())
}

fn check_ohttp_relay(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("path")?;
    entry.required_str("gateway")?;
    Ok(())
}

fn check_stub_zone(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("suffix")?;
    let Some(servers) = entry.array("servers", true)? else {
        return Err(ConfigError::Invalid(format!(
            "{entry}.servers needs at least one upstream DNS server"
        )));
    };
    for (item, value) in servers.iter().enumerate() {
        let raw = value.as_str().ok_or_else(|| {
            ConfigError::Invalid(format!("{entry}.servers[{item}]: must be a string"))
        })?;
        check_upstream(entry, "servers", item, raw)?;
    }
    Ok(())
}

fn check_upstream(entry: &Entry, field: &str, item: usize, raw: &str) -> Result<(), ConfigError> {
    if valid_upstream_spec(raw, true) {
        return Ok(());
    }
    Err(ConfigError::Invalid(format!(
        "{entry}.{field}[{item}]: expected an IP or udp|tcp|tls|https|quic|h3|odoh|ohttp://host[:port] or an sdns:// DNSCrypt stamp"
    )))
}

fn check_tsig_key(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("name")?;
    entry.required_str("secret")?;
    Ok(())
}

fn check_notify(entry: &Entry) -> Result<(), ConfigError> {
    if entry
        .required_str("address")?
        .parse::<SocketAddr>()
        .is_err()
    {
        return Err(ConfigError::Invalid(format!(
            "{entry}.address must be address:port"
        )));
    }
    entry.str("tsig_key")?;
    Ok(())
}

fn check_zone(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("origin")?;
    for field in [
        "file",
        "dnssec_key",
        "dnssec_ksk",
        "dnssec_key_next",
        "dnssec_algorithm",
    ] {
        entry.str(field)?;
    }
    for field in ["dnssec_sign", "dnssec_nsec3"] {
        entry.bool(field)?;
    }
    entry.int::<u16>("dnssec_nsec3_iterations")?;
    Ok(())
}

/// A secondary zone or a catalog, both transferred from a primary.
fn check_secondary(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("origin")?;
    if entry.required_str("primary")?.parse::<IpAddr>().is_err() {
        return Err(ConfigError::Invalid(format!(
            "{entry}.primary must be a numeric IP address"
        )));
    }
    for field in ["file", "tsig_key"] {
        entry.str(field)?;
    }
    entry.int::<u16>("primary_port")?;
    Ok(())
}

fn check_service_window(entry: &Entry) -> Result<(), ConfigError> {
    let Some(days) = entry.array("days", true)? else {
        return Err(ConfigError::Invalid(format!(
            "{entry}.days needs at least one day"
        )));
    };
    for (item, value) in days.iter().enumerate() {
        let Some(raw) = value.as_str() else {
            return Err(ConfigError::Invalid(format!(
                "{entry}.days[{item}]: must be a string"
            )));
        };
        if !valid_day(raw) && raw != "all" {
            return Err(ConfigError::Invalid(format!(
                "{entry}.days[{item}]: unknown day '{raw}'"
            )));
        }
    }
    let start = entry.required_str("start")?;
    let end = entry.required_str("end")?;
    let start_min = parse_hhmm_checked(start).ok_or_else(|| {
        ConfigError::Invalid(format!("{entry}.start: expected HH:MM (00:00..23:59)"))
    })?;
    let end_min = parse_hhmm_checked(end).ok_or_else(|| {
        ConfigError::Invalid(format!("{entry}.end: expected HH:MM (00:00..23:59)"))
    })?;
    if start_min == end_min {
        return Err(ConfigError::Invalid(format!(
            "{entry} start and end must differ"
        )));
    }
    Ok(())
}

fn check_dynamic_record(entry: &Entry) -> Result<(), ConfigError> {
    entry.required_str("name")?;
    let qtype = entry.str("qtype")?.unwrap_or("A");
    let mode = entry.str("mode")?.unwrap_or("random");
    if !matches!(qtype, "A" | "AAAA") {
        return Err(ConfigError::Invalid(format!(
            "{entry}.qtype: only A or AAAA is allowed"
        )));
    }
    if !matches!(mode, "random" | "weighted" | "round_robin" | "failover") {
        return Err(ConfigError::Invalid(format!(
            "{entry}.mode: unknown value '{mode}'"
        )));
    }
    let Some(values) = entry.array("values", true)? else {
        return Err(ConfigError::Invalid(format!(
            "{entry}.values needs at least one value"
        )));
    };
    for (item, value) in values.iter().enumerate() {
        let raw = value.as_str().ok_or_else(|| {
            ConfigError::Invalid(format!("{entry}.values[{item}]: must be a string"))
        })?;
        let (ip_raw, weight) = raw
            .split_once('|')
            .map_or((raw, None), |(ip, weight)| (ip, Some(weight)));
        let ip: IpAddr = ip_raw.trim().parse().map_err(|_| {
            ConfigError::Invalid(format!("{entry}.values[{item}] needs a valid IP address"))
        })?;
        if (qtype == "A" && !ip.is_ipv4()) || (qtype == "AAAA" && !ip.is_ipv6()) {
            return Err(ConfigError::Invalid(format!(
                "{entry}.values[{item}]: IP family does not match qtype"
            )));
        }
        if weight.is_some_and(|weight| mode != "weighted" || weight.trim().parse::<u32>().is_err())
        {
            return Err(ConfigError::Invalid(format!(
                "{entry}.values[{item}].weight is malformed"
            )));
        }
    }
    entry.int::<u32>("ttl")?;
    let probed = entry
        .int::<u16>("probe_port")?
        .is_some_and(|port| port != 0);
    if let Some(when_down) = entry.str("when_down")? {
        if WhenDown::parse(when_down).is_none() {
            return Err(ConfigError::Invalid(format!(
                "{entry}.when_down: unknown value '{when_down}'"
            )));
        }
        if mode != "failover" || !probed {
            return Err(ConfigError::Invalid(format!(
                "{entry}.when_down applies only to failover mode with probe_port set"
            )));
        }
    }
    Ok(())
}

fn valid_day(raw: &str) -> bool {
    matches!(raw, "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun")
}

/// One entry of a table array, named `array[index]` in errors.
struct Entry<'a> {
    array: &'a str,
    index: usize,
    table: &'a Value,
}

impl fmt::Display for Entry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]", self.array, self.index)
    }
}

impl<'a> Entry<'a> {
    fn only(&self, allowed: &[&str]) -> Result<(), ConfigError> {
        let fields = self
            .table
            .as_table()
            .ok_or_else(|| ConfigError::Invalid(format!("{self}: must be a table")))?;
        for field in fields.keys() {
            if !allowed.contains(&field.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "{self}: unknown key '{field}'"
                )));
            }
        }
        Ok(())
    }

    fn required_str(&self, field: &str) -> Result<&'a str, ConfigError> {
        self.table
            .get(field)
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| ConfigError::Invalid(format!("{self}.{field} needs a non-empty string")))
    }

    fn str(&self, field: &str) -> Result<Option<&'a str>, ConfigError> {
        self.table
            .get(field)
            .map(|value| {
                value.as_str().ok_or_else(|| {
                    ConfigError::Invalid(format!("{self}.{field}: must be a string"))
                })
            })
            .transpose()
    }

    fn bool(&self, field: &str) -> Result<(), ConfigError> {
        match self.table.get(field) {
            Some(value) if value.as_bool().is_none() => Err(ConfigError::Invalid(format!(
                "{self}.{field}: must be true or false"
            ))),
            _ => Ok(()),
        }
    }

    fn int<T: TryFrom<i64>>(&self, field: &str) -> Result<Option<T>, ConfigError> {
        let Some(value) = self.table.get(field) else {
            return Ok(None);
        };
        let i = value
            .as_int()
            .ok_or_else(|| ConfigError::Invalid(format!("{self}.{field}: must be an integer")))?;
        T::try_from(i).map(Some).map_err(|_| {
            ConfigError::Invalid(format!("{self}.{field}: integer out of range (={i})"))
        })
    }

    fn array(&self, field: &str, reject_empty: bool) -> Result<Option<&'a [Value]>, ConfigError> {
        let Some(raw) = self.table.get(field) else {
            return Ok(None);
        };
        let values = raw
            .as_array()
            .ok_or_else(|| ConfigError::Invalid(format!("{self}.{field}: must be an array")))?;
        if reject_empty && values.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "{self}.{field}: an empty array could be mistaken for matching everything; remove the field or give at least one value"
            )));
        }
        Ok(Some(values))
    }

    fn strings(&self, field: &str, reject_empty: bool) -> Result<Option<&'a [Value]>, ConfigError> {
        let values = self.array(field, reject_empty)?;
        for (item, value) in values.unwrap_or_default().iter().enumerate() {
            if value.as_str().is_none_or(|raw| raw.trim().is_empty()) {
                return Err(ConfigError::Invalid(format!(
                    "{self}.{field}[{item}]: must be a non-empty string"
                )));
            }
        }
        Ok(values)
    }

    fn parsed<T: FromStr>(
        &self,
        field: &str,
        hint: &str,
        reject_empty: bool,
    ) -> Result<(), ConfigError> {
        self.each(field, hint, reject_empty, |raw| raw.parse::<T>().is_ok())
    }

    /// Every item of `field` is a string `valid` accepts.
    fn each(
        &self,
        field: &str,
        hint: &str,
        reject_empty: bool,
        valid: impl Fn(&str) -> bool,
    ) -> Result<(), ConfigError> {
        let values = self.array(field, reject_empty)?.unwrap_or_default();
        for (item, value) in values.iter().enumerate() {
            if !value.as_str().is_some_and(&valid) {
                return Err(ConfigError::Invalid(format!(
                    "{self}.{field}[{item}]: expected {hint}"
                )));
            }
        }
        Ok(())
    }

    fn named_ips<T: FromStr>(&self, field: &str, address_kind: &str) -> Result<(), ConfigError> {
        let values = self.array(field, false)?.unwrap_or_default();
        for (item, value) in values.iter().enumerate() {
            let pair = value.as_array().ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "{self}.{field}[{item}]: must be a [name, address] array"
                ))
            })?;
            let valid = pair.len() == 2
                && pair[0].as_str().is_some_and(|name| !name.trim().is_empty())
                && pair[1]
                    .as_str()
                    .is_some_and(|address| address.parse::<T>().is_ok());
            if !valid {
                return Err(ConfigError::Invalid(format!(
                    "{self}.{field}[{item}]: expected [DNS name, {address_kind} address]"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::keys::Config;
    use crate::settings::entries::{UpdatePolicyRule, WhenDown};

    #[test]
    fn update_policy_rejects_fail_open_inputs() {
        let canonical = r#"
[[tsig_keys]]
name = "dhcp-key"
secret = "c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ=="

[[update_policy]]
action = "grant"
identity = "dhcp-key"
name = "*.dyn.example"
types = ["A", "AAAA", "CAA", "257"]
"#;
        assert!(Config::from_toml_str(canonical).is_ok());

        for invalid in [
            "action = \"grnat\"\nidentity = \"*\"\nname = \"*\"",
            "action = \"Grant\"\nidentity = \"*\"\nname = \"*\"",
            "identity = \"*\"\nname = \"*\"",
            "action = \"grant\"\nname = \"*\"",
            "action = \"grant\"\nidentity = \"*\"",
            "action = \"grant\"\nidentity = \"*\"\nname = \".dyn.example\"",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = []",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"*\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"a\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"BOGUS\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"41\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\noops = true",
        ] {
            let text = format!("[[update_policy]]\n{invalid}\n");
            assert!(Config::from_toml_str(&text).is_err(), "{invalid}");
        }

        let mut programmatic = Config::default();
        programmatic.update_policy.push(UpdatePolicyRule {
            action: "grant".to_string(),
            identity: String::new(),
            name: "*".to_string(),
            types: vec!["A".to_string()],
        });
        assert!(programmatic.validate().is_err());
    }

    #[test]
    fn every_nested_config_table_rejects_unknown_fields() {
        for array in [
            "clients",
            "dynamic_records",
            "local_zones",
            "ohttp_relays",
            "policy",
            "rewrites",
            "service_schedule",
            "stub_zones",
            "tsig_keys",
            "update_policy",
            "users",
            "views",
            "zones",
            "secondary",
            "catalog",
        ] {
            let text = format!("{array} = [{{ oops = true }}]\n");
            let error = Config::from_toml_str(&text).unwrap_err().to_string();
            assert!(
                error.contains("unknown key 'oops'"),
                "{array}가 내부 오타를 명시적으로 거부해야 함: {error}"
            );
        }
    }

    #[test]
    fn a_client_name_has_no_whitespace_around_it() {
        for name in [" a", "a\t"] {
            let text = format!("[[clients]]\nname = {name:?}\n");
            let error = Config::from_toml_str(&text).unwrap_err().to_string();
            assert!(error.contains("clients[0].name"), "{error}");
        }
        Config::from_toml_str("[[clients]]\nname = \"a b\"\n").unwrap();
    }

    #[test]
    fn secondary_and_catalog_require_table_arrays() {
        for array in ["secondary", "catalog"] {
            let text = format!("{array} = \"not-a-table-array\"\n");
            assert!(Config::from_toml_str(&text).is_err(), "{array}");
        }
    }

    #[test]
    fn nested_security_fields_reject_wrong_types_and_implicit_admin() {
        for text in [
            "clients = [{ name = \"phone\", disable_filtering = \"true\" }]\n",
            "clients = [{ ids = [\"192.0.2.1/32\"] }]\n",
            "users = [{ name = \"ops\", password_hash = \"hash\", role = 1 }]\n",
            "users = [{ name = \"ops\", password_hash = \"hash\" }]\n",
            "views = [{ name = \"office\", clients = [\"192.0.2.0/24\"], local_a = [\"bad\"] }]\n",
            "rewrites = [{ domain = \"router.example\", answer = 1 }]\n",
            "dynamic_records = [{ values = [\"192.0.2.1\"] }]\n",
            "local_zones = [{ name = \"local\", kind = 1 }]\n",
            "stub_zones = [{ suffix = 1, servers = [\"192.0.2.53\"] }]\n",
            "zones = [{ origin = \"example\", dnssec_sign = \"true\" }]\n",
            "secondary = [{ origin = \"example\", primary = 1 }]\n",
            "policy = [{ action = \"Block\" }]\n",
            "service_schedule = [{ days = [\"Mon\"], start = \"08:00\", end = \"09:00\" }]\n",
            "dynamic_records = [{ name = \"pool.example\", qtype = \"a\", values = [\"192.0.2.1\"] }]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text}");
        }
    }

    #[test]
    fn nested_integers_reject_values_their_field_cannot_hold() {
        for (text, path) in [
            (
                "dynamic_records = [{ name = \"pool.example\", values = [\"192.0.2.1\"], ttl = 4294967296 }]\n",
                "dynamic_records[0].ttl",
            ),
            (
                "dynamic_records = [{ name = \"pool.example\", values = [\"192.0.2.1\"], probe_port = 65536 }]\n",
                "dynamic_records[0].probe_port",
            ),
            (
                "zones = [{ origin = \"example.\", dnssec_nsec3_iterations = 65536 }]\n",
                "zones[0].dnssec_nsec3_iterations",
            ),
            (
                "secondary = [{ origin = \"example.\", primary = \"192.0.2.1\", primary_port = 65536 }]\n",
                "secondary[0].primary_port",
            ),
            (
                "catalog = [{ origin = \"catalog.example.\", primary = \"192.0.2.1\", primary_port = 65536 }]\n",
                "catalog[0].primary_port",
            ),
        ] {
            let error = Config::from_toml_str(text).unwrap_err().to_string();
            assert!(
                error.contains(&format!("{path}: integer out of range")),
                "{path}가 범위를 벗어난 정수를 거부해야 함: {error}"
            );
        }
    }

    #[test]
    fn when_down_is_read_only_where_failover_probes() {
        let record = |fields: &str| {
            format!("dynamic_records = [{{ name = \"pool.example\", values = [\"192.0.2.1\"], {fields} }}]\n")
        };
        let read = |fields: &str| {
            Config::from_toml_str(&record(fields))
                .map(|cfg| cfg.dynamic_records[0].when_down)
                .map_err(|error| error.to_string())
        };
        assert_eq!(
            read("mode = \"failover\", probe_port = 443, when_down = \"last_known_healthy\""),
            Ok(WhenDown::LastKnownHealthy)
        );
        assert_eq!(
            read("mode = \"failover\", probe_port = 443"),
            Ok(WhenDown::First),
            "적지 않으면 첫 주소여야 한다"
        );
        for (fields, expected) in [
            (
                "mode = \"failover\", probe_port = 443, when_down = \"none\"",
                "unknown value 'none'",
            ),
            (
                "mode = \"round_robin\", probe_port = 443, when_down = \"servfail\"",
                "applies only to failover",
            ),
            (
                "mode = \"failover\", when_down = \"nodata\"",
                "applies only to failover",
            ),
            (
                "mode = \"failover\", probe_port = 0, when_down = \"nodata\"",
                "applies only to failover",
            ),
        ] {
            let error = read(fields).unwrap_err();
            assert!(error.contains(expected), "{fields}: {error}");
        }
    }
}
