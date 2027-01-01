use super::*;

#[test]
fn dhcp6_interface_index_is_bounded_and_visible() {
    let config = Config::from_toml_str("dhcp6_interface_index = 17\n").unwrap();
    assert_eq!(config.dhcp6_interface_index, 17);
    assert!(config
        .effective_json()
        .to_string()
        .contains("\"dhcp6_interface_index\":17"));
    assert!(Config::from_toml_str("dhcp6_interface_index = 4294967296\n").is_err());
}

#[test]
fn dhcp_lease_lifetime_must_fit_the_wire() {
    assert!(Config::from_toml_str("dhcp_lease_secs = 0\n").is_err());
    assert!(Config::from_toml_str("dhcp_lease_secs = 4294967296\n").is_err());
    assert_eq!(
        Config::from_toml_str("dhcp_lease_secs = 4294967295\n")
            .unwrap()
            .dhcp_lease_secs,
        u64::from(u32::MAX)
    );
}

#[test]
fn unsendable_edge_service_values_are_rejected() {
    for text in [
        "dhcp_local_domain = \"bad domain\"\n",
        "dhcp_tftp_server = \"bogus\"\n",
        "dhcp_tftp_server = \"fd00::1\"\n",
        "dhcp6_dns = [\"10.0.0.1\"]\n",
        "ra_prefix = \"fd31:e5e5::\"\n",
        "ra_prefix = \"fd31:e5e5::/129\"\n",
        "ra_prefix = \"fd31:e5e5::1/64\"\n",
        "ra_prefix = \"10.0.0.0/8\"\n",
        "ra_interval = 0\n",
        "ra_interval = 100000\n",
        "ra_router_lifetime = 65535\n",
        "ra_interval = 600\nra_router_lifetime = 300\n",
        "ra_mtu = 100\n",
        "ra_dns = [\"10.0.0.53\"]\n",
    ] {
        assert!(Config::from_toml_str(text).is_err(), "{text:?}");
    }
    let long = format!("dhcp_boot_file = \"{}\"\n", "b".repeat(256));
    assert!(Config::from_toml_str(&long).is_err());
    Config::from_toml_str(
        "dhcp_local_domain = \"home.arpa\"\ndhcp_tftp_server = \"10.0.0.2\"\ndhcp6_dns = [\"fd00::53\"]\nra_prefix = \"fd31:e5e5::/64\"\nra_interval = 30\nra_router_lifetime = 0\nra_mtu = 1500\nra_dns = [\"fd00::53\"]\n",
    )
    .expect("쓸 수 있는 값은 받아들인다");
}

#[test]
fn ra_dns_holds_what_fits_in_one_advertisement() {
    let servers = |count: usize| {
        let list: Vec<String> = (1..=count).map(|i| format!("\"fd00::{i:x}\"")).collect();
        format!("ra_dns = [{}]\n", list.join(", "))
    };
    assert_eq!(
        Config::from_toml_str(&servers(MAX_RA_DNS))
            .unwrap()
            .ra_dns
            .len(),
        73
    );
    let error = Config::from_toml_str(&servers(MAX_RA_DNS + 1)).unwrap_err();
    assert!(error.to_string().contains("at most 73"), "{error}");
}

#[test]
fn tftp_off_loopback_needs_a_read_allow_list() {
    let base = "tftp_enable = true
tftp_root = \"/srv/tftp\"
";
    let error = Config::from_toml_str(&format!(
        "{base}tftp_listen = \"0.0.0.0:69\"
"
    ))
    .expect_err("TFTP on a network address without tftp_read_allow was accepted");
    assert!(error.to_string().contains("tftp_read_allow"), "{error}");
    let cfg = Config::from_toml_str(&format!(
        "{base}tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/24\"]
"
    ))
    .unwrap();
    assert_eq!(cfg.tftp_read_allow.len(), 1);
    Config::from_toml_str(&format!(
        "{base}tftp_listen = \"127.0.0.1:69\"
"
    ))
    .unwrap();
    Config::from_toml_str(
        "tftp_listen = \"0.0.0.0:69\"
",
    )
    .unwrap();
    assert!(Config::from_toml_str(
        "tftp_read_allow = [\"bogus\"]
"
    )
    .is_err());
}

#[test]
fn tftp_writes_off_loopback_without_allow_list_are_advised() {
    let cfg = Config::from_toml_str(
        "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/16\"]
tftp_writable = true
",
    )
    .unwrap();
    assert!(
        cfg.advisories()
            .iter()
            .any(|line| line.contains("tftp_write_allow")),
        "writable TFTP off loopback without tftp_write_allow was not advised"
    );
    let cfg = Config::from_toml_str(
        "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/16\"]
tftp_writable = true
tftp_write_allow = [\"192.168.0.0/16\"]
",
    )
    .unwrap();
    assert!(!cfg
        .advisories()
        .iter()
        .any(|line| line.contains("tftp_write_allow")));
    Config::from_toml_str(
        "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"127.0.0.1:69\"
tftp_writable = true
",
    )
    .unwrap();
}

#[test]
fn the_subnet_is_that_of_the_server() {
    let subnet = |server: Option<&str>, mask: Option<&str>| {
        let cfg = Config {
            dhcp_server_ip: server.map(Into::into),
            dhcp_subnet_mask: mask.map(Into::into),
            ..Config::default()
        };
        cfg.dhcp_subnet()
            .map(|(server, mask)| format!("{server} {mask}"))
    };
    for (server, mask, expected) in [
        (Some("10.0.0.1"), None, Ok("10.0.0.1 255.255.255.0")),
        (
            Some("10.0.0.1"),
            Some("255.255.240.0"),
            Ok("10.0.0.1 255.255.240.0"),
        ),
        (
            Some("10.0.0.1"),
            Some("255.255.255.255"),
            Ok("10.0.0.1 255.255.255.255"),
        ),
        (None, None, Err("dhcp_server_ip is required")),
        (Some("10.0.0"), None, Err("dhcp_server_ip is malformed")),
        (
            Some("10.0.0.1"),
            Some("/24"),
            Err("dhcp_subnet_mask is malformed"),
        ),
        (
            Some("10.0.0.1"),
            Some("0.0.0.0"),
            Err("dhcp_subnet_mask must be a valid netmask with contiguous bits"),
        ),
        (
            Some("10.0.0.1"),
            Some("255.0.255.0"),
            Err("dhcp_subnet_mask must be a valid netmask with contiguous bits"),
        ),
        (
            Some("10.0.0.1"),
            Some("0.0.0.255"),
            Err("dhcp_subnet_mask must be a valid netmask with contiguous bits"),
        ),
    ] {
        let expected = expected.map(str::to_string).map_err(str::to_string);
        assert_eq!(subnet(server, mask), expected, "{server:?} {mask:?}");
    }
}
