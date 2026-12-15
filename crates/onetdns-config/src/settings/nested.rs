//! Checks the fields of each table-array entry before it is read.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use onetdns_core::IpNet;

use super::authority::validate_update_policy_values;
use super::entries::garr;
use super::formats::{parse_hhmm_checked, valid_qtype, validate_optional_time_pair};
use super::load::ConfigError;
use super::upstream::valid_upstream_spec;
use crate::toml::Value;

#[expect(clippy::too_many_lines)]
pub(super) fn validate_nested_config(root: &Value) -> Result<(), ConfigError> {
    const NESTED_FIELDS: &[(&str, &[&str])] = &[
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
        ),
        (
            "dynamic_records",
            &["name", "qtype", "mode", "values", "ttl", "probe_port"],
        ),
        ("local_zones", &["name", "kind", "records"]),
        (
            "policy",
            &[
                "action", "clients", "suffixes", "qtypes", "rewrite", "days", "start", "end",
            ],
        ),
        ("ohttp_relays", &["path", "gateway"]),
        ("rewrites", &["domain", "answer"]),
        (
            "secondary",
            &["origin", "file", "primary", "primary_port", "tsig_key"],
        ),
        ("notify", &["address", "tsig_key"]),
        ("service_schedule", &["days", "start", "end"]),
        ("stub_zones", &["suffix", "servers"]),
        ("tsig_keys", &["name", "secret"]),
        ("update_policy", &["action", "identity", "name", "types"]),
        ("users", &["name", "password_hash", "role"]),
        ("views", &["name", "clients", "local_a", "local_aaaa"]),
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
        ),
        (
            "catalog",
            &["origin", "file", "primary", "primary_port", "tsig_key"],
        ),
    ];
    for (array, fields) in NESTED_FIELDS {
        for (index, table) in garr(root, array).iter().enumerate() {
            check_nested_fields(table, array, index, fields)?;
        }
    }

    for (index, table) in garr(root, "clients").iter().enumerate() {
        required_nested_str(table, "clients", index, "name")?;
        check_nested_string_array(table, "clients", index, "client_ids", false)?;
        check_nested_string_array(table, "clients", index, "mac", false)?;
        check_nested_string_array(table, "clients", index, "tags", false)?;
        check_nested_string_array(table, "clients", index, "block", false)?;
        check_nested_string_array(table, "clients", index, "allow", false)?;
        check_nested_string_array(table, "clients", index, "blocked_services", false)?;
        check_nested_string_array(table, "clients", index, "upstreams", false)?;
        check_nested_typed_array::<IpNet>(
            table,
            "clients",
            index,
            "ids",
            "CIDR (for example 192.168.0.0/24)",
            false,
        )?;
        for field in [
            "disable_filtering",
            "safe_search",
            "ignore_querylog",
            "ignore_stats",
        ] {
            check_nested_bool(table, "clients", index, field)?;
        }
        if let Some(upstreams) = nested_array(table, "clients", index, "upstreams", false)? {
            for (item, value) in upstreams.iter().enumerate() {
                let Some(raw) = value.as_str() else {
                    continue;
                };
                if !valid_upstream_spec(raw, true) {
                    return Err(ConfigError::Invalid(format!(
                        "clients[{index}].upstreams[{item}]: expected an IP or udp|tcp|tls|https|quic|h3|odoh|ohttp://host[:port] or an sdns:// DNSCrypt stamp"
                    )));
                }
            }
        }
    }

    for (index, table) in garr(root, "policy").iter().enumerate() {
        let action = required_nested_str(table, "policy", index, "action")?;
        if !matches!(action, "block" | "allow" | "refuse" | "rewrite") {
            return Err(ConfigError::Invalid(format!(
                "Set `policy[{index}].action` to one of `block`, `allow`, `refuse`, or `rewrite`"
            )));
        }
        if action == "rewrite" {
            let raw = required_nested_str(table, "policy", index, "rewrite")?;
            if raw.parse::<Ipv4Addr>().is_err() {
                return Err(ConfigError::Invalid(format!(
                    "Set `policy[{index}].rewrite` to a valid IPv4 address"
                )));
            }
        }
        check_nested_typed_array::<IpNet>(table, "policy", index, "clients", "CIDR", true)?;
        check_nested_string_array(table, "policy", index, "suffixes", true)?;
        if let Some(values) = nested_array(table, "policy", index, "qtypes", true)? {
            for (item, value) in values.iter().enumerate() {
                let Some(raw) = value.as_str() else {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].qtypes[{item}]` must be a DNS record type written as a string"
                    )));
                };
                if !valid_qtype(raw) {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].qtypes[{item}]` has an unknown DNS record type: '{raw}'"
                    )));
                }
            }
        }
        if let Some(values) = nested_array(table, "policy", index, "days", true)? {
            for (item, value) in values.iter().enumerate() {
                let Some(raw) = value.as_str() else {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].days[{item}]` must be a day of the week written as a string"
                    )));
                };
                if !valid_day(raw) {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].days[{item}]` has an unknown day of the week: '{raw}'"
                    )));
                }
            }
        }
        validate_optional_time_pair(table, "policy", index)?;
    }

    for (index, table) in garr(root, "update_policy").iter().enumerate() {
        let action = required_nested_str(table, "update_policy", index, "action")?;
        let identity = required_nested_str(table, "update_policy", index, "identity")?;
        let name = required_nested_str(table, "update_policy", index, "name")?;
        let types = nested_array(table, "update_policy", index, "types", true)?
            .map(|values| {
                values
                    .iter()
                    .enumerate()
                    .map(|(item, value)| {
                        value.as_str().ok_or_else(|| {
                            ConfigError::Invalid(format!(
                                "`update_policy[{index}].types[{item}]` must be a DNS record type written as a string"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        validate_update_policy_values(index, action, identity, name, types)?;
    }

    for (index, table) in garr(root, "users").iter().enumerate() {
        required_nested_str(table, "users", index, "name")?;
        required_nested_str(table, "users", index, "password_hash")?;
        let role = required_nested_str(table, "users", index, "role")?;
        if !matches!(role, "admin" | "readonly") {
            return Err(ConfigError::Invalid(format!(
                "Set users[{index}].role to exactly `admin` or `readonly`"
            )));
        }
    }

    for (index, table) in garr(root, "views").iter().enumerate() {
        required_nested_str(table, "views", index, "name")?;
        let Some(_) = nested_array(table, "views", index, "clients", true)? else {
            return Err(ConfigError::Invalid(format!(
                "views[{index}].clients needs at least one target"
            )));
        };
        check_nested_string_array(table, "views", index, "clients", true)?;
        check_nested_named_ip_array::<Ipv4Addr>(table, "views", index, "local_a", "IPv4")?;
        check_nested_named_ip_array::<Ipv6Addr>(table, "views", index, "local_aaaa", "IPv6")?;
    }

    for (index, table) in garr(root, "rewrites").iter().enumerate() {
        required_nested_str(table, "rewrites", index, "domain")?;
        required_nested_str(table, "rewrites", index, "answer")?;
    }

    for (index, table) in garr(root, "local_zones").iter().enumerate() {
        required_nested_str(table, "local_zones", index, "name")?;
        check_nested_str(table, "local_zones", index, "kind")?;
        let kind = table
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("refuse");
        if !matches!(
            kind,
            "deny" | "refuse" | "static" | "redirect" | "always_null" | "transparent"
        ) {
            return Err(ConfigError::Invalid(format!(
                "local_zones[{index}].kind has an unknown value: '{kind}'"
            )));
        }
        let records_required = matches!(kind, "static" | "redirect");
        check_nested_string_array(table, "local_zones", index, "records", records_required)?;
        if records_required && table.get("records").is_none() {
            return Err(ConfigError::Invalid(format!(
                "local_zones[{index}].records needs at least one answer value"
            )));
        }
    }

    for (index, table) in garr(root, "ohttp_relays").iter().enumerate() {
        required_nested_str(table, "ohttp_relays", index, "path")?;
        required_nested_str(table, "ohttp_relays", index, "gateway")?;
    }

    for (index, table) in garr(root, "stub_zones").iter().enumerate() {
        required_nested_str(table, "stub_zones", index, "suffix")?;
        let Some(servers) = nested_array(table, "stub_zones", index, "servers", true)? else {
            return Err(ConfigError::Invalid(format!(
                "stub_zones[{index}].servers needs at least one upstream DNS server"
            )));
        };
        for (item, value) in servers.iter().enumerate() {
            let raw = value.as_str().ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "stub_zones[{index}].servers[{item}]: must be a string"
                ))
            })?;
            if !valid_upstream_spec(raw, true) {
                return Err(ConfigError::Invalid(format!(
                    "stub_zones[{index}].servers[{item}]: expected an IP or udp|tcp|tls|https|quic|h3|odoh|ohttp://host[:port] or an sdns:// DNSCrypt stamp"
                )));
            }
        }
    }

    for (index, table) in garr(root, "tsig_keys").iter().enumerate() {
        required_nested_str(table, "tsig_keys", index, "name")?;
        required_nested_str(table, "tsig_keys", index, "secret")?;
    }

    for (index, table) in garr(root, "notify").iter().enumerate() {
        let address = required_nested_str(table, "notify", index, "address")?;
        if address.parse::<SocketAddr>().is_err() {
            return Err(ConfigError::Invalid(format!(
                "notify[{index}].address must be address:port"
            )));
        }
        check_nested_str(table, "notify", index, "tsig_key")?;
    }

    for (index, table) in garr(root, "zones").iter().enumerate() {
        required_nested_str(table, "zones", index, "origin")?;
        for field in [
            "file",
            "dnssec_key",
            "dnssec_ksk",
            "dnssec_key_next",
            "dnssec_algorithm",
        ] {
            check_nested_str(table, "zones", index, field)?;
        }
        for field in ["dnssec_sign", "dnssec_nsec3"] {
            check_nested_bool(table, "zones", index, field)?;
        }
    }

    for array in ["secondary", "catalog"] {
        for (index, table) in garr(root, array).iter().enumerate() {
            required_nested_str(table, array, index, "origin")?;
            let primary = required_nested_str(table, array, index, "primary")?;
            if primary.parse::<IpAddr>().is_err() {
                return Err(ConfigError::Invalid(format!(
                    "{array}[{index}].primary must be a numeric IP address"
                )));
            }
            for field in ["file", "tsig_key"] {
                check_nested_str(table, array, index, field)?;
            }
        }
    }

    for (index, table) in garr(root, "service_schedule").iter().enumerate() {
        let Some(days) = nested_array(table, "service_schedule", index, "days", true)? else {
            return Err(ConfigError::Invalid(format!(
                "service_schedule[{index}].days needs at least one day"
            )));
        };
        for (item, value) in days.iter().enumerate() {
            let Some(raw) = value.as_str() else {
                return Err(ConfigError::Invalid(format!(
                    "service_schedule[{index}].days[{item}]: must be a string"
                )));
            };
            if !valid_day(raw) && raw != "all" {
                return Err(ConfigError::Invalid(format!(
                    "service_schedule[{index}].days[{item}]: unknown day '{raw}'"
                )));
            }
        }
        let start = required_nested_str(table, "service_schedule", index, "start")?;
        let end = required_nested_str(table, "service_schedule", index, "end")?;
        let start_min = parse_hhmm_checked(start).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "service_schedule[{index}].start: expected HH:MM (00:00..23:59)"
            ))
        })?;
        let end_min = parse_hhmm_checked(end).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "service_schedule[{index}].end: expected HH:MM (00:00..23:59)"
            ))
        })?;
        if start_min == end_min {
            return Err(ConfigError::Invalid(format!(
                "service_schedule[{index}] start and end must differ"
            )));
        }
    }

    for (index, table) in garr(root, "dynamic_records").iter().enumerate() {
        required_nested_str(table, "dynamic_records", index, "name")?;
        check_nested_str(table, "dynamic_records", index, "qtype")?;
        check_nested_str(table, "dynamic_records", index, "mode")?;
        let qtype = table.get("qtype").and_then(Value::as_str).unwrap_or("A");
        if !matches!(qtype, "A" | "AAAA") {
            return Err(ConfigError::Invalid(format!(
                "dynamic_records[{index}].qtype: only A or AAAA is allowed"
            )));
        }
        let mode = table
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("random");
        if !matches!(mode, "random" | "weighted" | "round_robin" | "failover") {
            return Err(ConfigError::Invalid(format!(
                "dynamic_records[{index}].mode: unknown value '{mode}'"
            )));
        }
        let Some(values) = nested_array(table, "dynamic_records", index, "values", true)? else {
            return Err(ConfigError::Invalid(format!(
                "dynamic_records[{index}].values needs at least one value"
            )));
        };
        for (item, value) in values.iter().enumerate() {
            let raw = value.as_str().ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "dynamic_records[{index}].values[{item}]: must be a string"
                ))
            })?;
            let (ip_raw, weight_raw) = raw
                .split_once('|')
                .map_or((raw, None), |(ip, weight)| (ip, Some(weight)));
            let ip: IpAddr = ip_raw.trim().parse().map_err(|_| {
                ConfigError::Invalid(format!(
                    "dynamic_records[{index}].values[{item}] needs a valid IP address"
                ))
            })?;
            if (qtype == "A" && !ip.is_ipv4()) || (qtype == "AAAA" && !ip.is_ipv6()) {
                return Err(ConfigError::Invalid(format!(
                    "dynamic_records[{index}].values[{item}]: IP family does not match qtype"
                )));
            }
            if let Some(weight) = weight_raw {
                if mode != "weighted" || weight.trim().parse::<u32>().is_err() {
                    return Err(ConfigError::Invalid(format!(
                        "dynamic_records[{index}].values[{item}].weight is malformed"
                    )));
                }
            }
        }
    }

    check_nested_int_range::<u32>(root, "dynamic_records", "ttl")?;
    check_nested_int_range::<u16>(root, "dynamic_records", "probe_port")?;
    check_nested_int_range::<u16>(root, "zones", "dnssec_nsec3_iterations")?;
    check_nested_int_range::<u16>(root, "secondary", "primary_port")?;
    check_nested_int_range::<u16>(root, "catalog", "primary_port")?;
    Ok(())
}

fn check_nested_fields(
    table: &Value,
    array: &str,
    index: usize,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    let fields = table
        .as_table()
        .ok_or_else(|| ConfigError::Invalid(format!("{array}[{index}]: must be a table")))?;
    for field in fields.keys() {
        if !allowed.contains(&field.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}]: unknown key '{field}'"
            )));
        }
    }
    Ok(())
}

fn required_nested_str<'a>(
    table: &'a Value,
    array: &str,
    index: usize,
    field: &str,
) -> Result<&'a str, ConfigError> {
    table
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            ConfigError::Invalid(format!("{array}[{index}].{field} needs a non-empty string"))
        })
}

fn check_nested_str(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
) -> Result<(), ConfigError> {
    if let Some(value) = table.get(field) {
        if value.as_str().is_none() {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}: must be a string"
            )));
        }
    }
    Ok(())
}

fn check_nested_bool(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
) -> Result<(), ConfigError> {
    if let Some(value) = table.get(field) {
        if value.as_bool().is_none() {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}: must be true or false"
            )));
        }
    }
    Ok(())
}

fn check_nested_named_ip_array<T: FromStr>(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
    address_kind: &str,
) -> Result<(), ConfigError> {
    let Some(values) = nested_array(table, array, index, field, false)? else {
        return Ok(());
    };
    for (item, value) in values.iter().enumerate() {
        let pair = value.as_array().ok_or_else(|| {
            ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: must be a [name, address] array"
            ))
        })?;
        let valid = pair.len() == 2
            && pair[0].as_str().is_some_and(|name| !name.trim().is_empty())
            && pair[1]
                .as_str()
                .is_some_and(|address| address.parse::<T>().is_ok());
        if !valid {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: expected [DNS name, {address_kind} address]"
            )));
        }
    }
    Ok(())
}

fn nested_array<'a>(
    table: &'a Value,
    array: &str,
    index: usize,
    field: &str,
    reject_empty: bool,
) -> Result<Option<&'a [Value]>, ConfigError> {
    let Some(raw) = table.get(field) else {
        return Ok(None);
    };
    let values = raw.as_array().ok_or_else(|| {
        ConfigError::Invalid(format!("{array}[{index}].{field}: must be an array"))
    })?;
    if reject_empty && values.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{array}[{index}].{field}: an empty array could be mistaken for matching everything; remove the field or give at least one value"
        )));
    }
    Ok(Some(values))
}

fn check_nested_string_array(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
    reject_empty: bool,
) -> Result<(), ConfigError> {
    let Some(values) = nested_array(table, array, index, field, reject_empty)? else {
        return Ok(());
    };
    for (item, value) in values.iter().enumerate() {
        if value.as_str().is_none_or(|raw| raw.trim().is_empty()) {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: must be a non-empty string"
            )));
        }
    }
    Ok(())
}

fn check_nested_typed_array<T: FromStr>(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
    hint: &str,
    reject_empty: bool,
) -> Result<(), ConfigError> {
    let Some(values) = nested_array(table, array, index, field, reject_empty)? else {
        return Ok(());
    };
    for (item, value) in values.iter().enumerate() {
        let valid = value.as_str().is_some_and(|raw| raw.parse::<T>().is_ok());
        if !valid {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: expected {hint}"
            )));
        }
    }
    Ok(())
}

fn valid_day(raw: &str) -> bool {
    matches!(raw, "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun")
}

fn check_nested_int_range<T>(root: &Value, array_key: &str, field: &str) -> Result<(), ConfigError>
where
    T: TryFrom<i64>,
{
    for (idx, value) in garr(root, array_key).iter().enumerate() {
        if let Some(raw_field) = value.get(field) {
            let i = raw_field.as_int().ok_or_else(|| {
                ConfigError::Invalid(format!("{array_key}[{idx}].{field}: must be an integer"))
            })?;
            T::try_from(i).map_err(|_| {
                ConfigError::Invalid(format!(
                    "{array_key}[{idx}].{field}: integer out of range (={i})"
                ))
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::keys::Config;
    use crate::settings::entries::UpdatePolicyRule;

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
}
