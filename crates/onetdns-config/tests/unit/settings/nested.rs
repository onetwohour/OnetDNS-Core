use crate::entries::{UpdatePolicyRule, WhenDown};
use crate::keys::Config;

#[test]
fn policy_suffixes_are_domain_names() {
    let load = |suffix: &str| {
        Config::from_toml_str(&format!(
            "[[policy]]\naction = \"block\"\nsuffixes = [\"{suffix}\"]\n"
        ))
    };
    for valid in [
        "ads.example",
        ".ads.example",
        "ads.example.",
        ".",
        "광고.example",
    ] {
        assert!(load(valid).is_ok(), "{valid}");
    }
    let long_label = "a".repeat(64);
    for invalid in ["", "ads..example", long_label.as_str()] {
        assert!(load(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn policy_record_types_go_by_name_or_number() {
    let load = |qtype: &str| {
        Config::from_toml_str(&format!(
            "[[policy]]\naction = \"block\"\nqtypes = [\"{qtype}\"]\n"
        ))
    };
    for known in ["A", "https", " CAA ", "TYPE64", "257", "ANY"] {
        assert!(load(known).is_ok(), "{known}");
    }
    for unknown in ["", "CAB", "TYPE", "+5", "65536"] {
        assert!(load(unknown).is_err(), "{unknown}");
    }
}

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
