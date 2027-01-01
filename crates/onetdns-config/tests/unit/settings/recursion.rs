use super::*;
use crate::settings::testing::saved_with_advisory;

#[test]
fn split_and_family_contradictions_are_rejected() {
    for text in [
        "do_ip4 = false\ndo_ip6 = false\n",
        "prefer_ip4 = true\nprefer_ip6 = true\n",
        "root_hints = [\"192.0.2.1\", \"192.0.2.2\"]\ndo_ip4 = false\n",
        "root_hints = [\"2001:db8::1\"]\ndo_ip6 = false\n",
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
    for family in ["do_ip4", "do_ip6"] {
        let text = format!("root_hints = [\"192.0.2.1\", \"2001:db8::1\"]\n{family} = false\n");
        Config::from_toml_str(&text).expect("물을 수 있는 루트가 남은 설정은 받아들인다");
    }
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

    let parsed =
        Config::from_toml_str("backend = \"recurse\"\nrecurse_opportunistic_encryption = true\n")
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
