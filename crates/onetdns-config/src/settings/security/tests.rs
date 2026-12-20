use super::*;
use onetdns_core::IpNet;

use crate::mode::Mode;
use crate::settings::testing::saved_with_advisory;

#[test]
fn strict_cookies_without_tcp_are_flagged() {
    let flagged = |toml: &str| {
        Config::from_toml_str(toml)
            .unwrap()
            .advisories()
            .iter()
            .any(|warning| warning.contains("`cookies = \"strict\"`"))
    };
    let listen = "listen = [\"127.0.0.1:15353\"]\ncookies = \"strict\"\n";
    assert!(flagged(&format!("{listen}do_tcp = false\n")));
    assert!(!flagged(listen));
    assert!(!flagged(&format!(
        "{listen}do_tcp = false\ndo_udp = false\n"
    )));
    assert!(!flagged(
        "listen = []\ncookies = \"strict\"\ndo_tcp = false\n"
    ));
}

#[test]
/// Dropping to root would change nothing.
fn privilege_drop_configuration_requires_non_root_user_and_group() {
    // Values wrong in themselves are refused: an empty name or root is no one to drop to.
    for text in [
        "run_as_user = \"\"\n",
        "run_as_user = \"root\"\n",
        "run_as_user = \"00\"\n",
        "run_as_user = \"dns\"\nrun_as_group = \"\"\n",
        "run_as_user = \"dns\"\nrun_as_group = \"root\"\n",
        "run_as_user = \"dns\"\nrun_as_group = \"0\"\n",
    ] {
        assert!(
            Config::from_toml_str(text).is_err(),
            "값이 틀렸으면 거절: {text:?}"
        );
    }
    // A missing pair is advised, not refused.
    assert!(saved_with_advisory("run_as_group = \"dns\"\n"));
    Config::from_toml_str("run_as_user = \"dns\"\nrun_as_group = \"dns\"\n")
        .expect("비-root 사용자/그룹은 허용");
    Config::from_toml_str("run_as_user = \"65534\"\nrun_as_group = \"65534\"\n")
        .expect("비-root 숫자 UID/GID는 허용");
    assert_eq!(
        saved_with_advisory("run_as_user = \"dns\"\n"),
        !cfg!(target_os = "linux"),
        "권한 낮추기가 없는 운영체제에서는 그대로 실행된다는 것을 알려야 한다"
    );
}

#[test]
/// An open resolver is an amplification tool, but rate limits are the operator's choice.
fn public_mode_without_rate_limit_is_accepted_with_warning() {
    let e = Config::from_toml_str(
        "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nrate_limit_per_sec = 0\nrate_limit_burst = 0\n",
    );
    let cfg = e.expect("속도 제한을 걸지 말지는 운영자가 정한다");
    assert!(
        cfg.open_resolver_warnings()
            .iter()
            .any(|line| line.contains("amplification")),
        "막지는 않되 위험은 반드시 알려야 합니다"
    );
}

#[test]
/// Unreachable from other hosts it cannot amplify; warning anyway would make the warning
/// indistinguishable from real risk and get it ignored.
fn public_mode_bound_to_loopback_only_warns_about_nothing() {
    let cfg = Config::from_toml_str(
        "mode = \"public\"
listen = [\"127.0.0.1:53\"]
rate_limit_per_sec = 0
rate_limit_burst = 0
",
    )
    .expect("루프백에 묶인 공개 모드도 설정으로는 유효합니다");
    assert!(
        cfg.open_resolver_warnings().is_empty(),
        "밖에서 닿지 못하는 서버에 열린 리졸버 경고를 내면 안 됩니다"
    );
}

#[test]
/// Bound to a public address with an empty allow list, even a Personal config with no mode is
/// an open resolver; narrowing sources with an allow list is not, even when reachable.
fn open_resolver_warning_follows_real_exposure_not_mode() {
    let open = Config::from_toml_str(
        "listen = [\"0.0.0.0:53\"]\nacl_allow = []\nrate_limit_per_sec = 0\nrate_limit_burst = 0\n",
    )
    .expect("mode 를 적지 않은 Personal 설정도 유효합니다");
    assert!(
        open.open_resolver_warnings()
            .iter()
            .any(|line| line.contains("amplification")),
        "Personal 이라도 외부에 열려 있으면 증폭 위험을 알려야 합니다"
    );

    let scoped = Config::from_toml_str(
        "listen = [\"0.0.0.0:53\"]\nacl_allow = [\"192.0.2.0/24\"]\nrate_limit_per_sec = 0\nrate_limit_burst = 0\n",
    )
    .expect("허용 목록으로 출처를 좁힌 설정도 유효합니다");
    assert!(
        scoped.open_resolver_warnings().is_empty(),
        "출처를 좁힌 서버는 공개 리졸버가 아니므로 경고하지 않습니다"
    );
}

#[test]
/// That is what public mode is for.
fn public_mode_rate_limited_open_acl_is_ok() {
    Config::from_toml_str(
        "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nrate_limit_per_sec = 100\nrate_limit_burst = 200\n",
    )
    .expect("레이트리밋 있는 공개 리졸버는 허용");
}

#[test]
fn public_mode_without_acl_stays_default_allow_not_forced() {
    let cfg = Config::from_toml_str(
        "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nacl_deny = [\"192.0.2.0/24\"]\nrate_limit_per_sec = 100\nrate_limit_burst = 200\n",
    )
    .unwrap();
    assert!(cfg.acl_allow.is_empty(), "acl_allow를 강제로 채우지 않음");
    assert!(cfg.acl_default_allow());
}

#[test]
fn personal_mode_without_acl_materializes_trusted_networks() {
    let cfg = Config::from_toml_str("mode = \"personal\"\nlisten = [\"127.0.0.1:53\"]\n").unwrap();
    assert_eq!(cfg.acl_allow, Mode::Personal.preset_acl_allow());
    assert!(!cfg.acl_default_allow());
}

#[test]
/// Filling it would overturn the operator's intent.
fn explicit_empty_acl_remains_unrestricted() {
    let cfg = Config::from_toml_str("mode = \"personal\"\nacl_allow = []\n").unwrap();
    assert!(cfg.acl_allow.is_empty());
    assert!(cfg.acl_default_allow());
}

#[test]
fn public_mode_nonempty_allow_list_is_closed_to_unlisted_clients() {
    let cfg = Config::from_toml_str(
        "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nacl_allow = [\"203.0.113.0/24\"]\nrate_limit_per_sec = 100\nrate_limit_burst = 200\n",
    )
    .unwrap();
    assert!(!cfg.acl_default_allow());
}

#[test]
fn acl_drop_reads_networks_and_rejects_invalid_ones() {
    let cfg =
        Config::from_toml_str("acl_drop = [\"198.51.100.0/24\", \"2001:db8::/32\"]\n").unwrap();
    assert_eq!(
        cfg.acl_drop,
        vec![
            "198.51.100.0/24".parse::<IpNet>().unwrap(),
            "2001:db8::/32".parse::<IpNet>().unwrap(),
        ]
    );
    let error =
        Config::from_toml_str("acl_drop = [\"198.51.100.0/24\", \"not-a-cidr\"]\n").unwrap_err();
    assert!(
        format!("{error}").contains("acl_drop[1]"),
        "틀린 항목의 위치를 알려야 합니다: {error}"
    );
}

#[test]
/// Reading a typo as deny would leave the operator believing clients are dropped.
fn acl_unlisted_reads_values_and_rejects_others() {
    assert_eq!(Config::default().acl_unlisted, AclUnlisted::Deny);
    assert_eq!(
        Config::from_toml_str("acl_unlisted = \"drop\"\n")
            .unwrap()
            .acl_unlisted,
        AclUnlisted::Drop
    );
    assert_eq!(
        Config::from_toml_str("acl_unlisted = \"deny\"\n")
            .unwrap()
            .acl_unlisted,
        AclUnlisted::Deny
    );
    for bad in ["acl_unlisted = \"silent\"\n", "acl_unlisted = true\n"] {
        let error = Config::from_toml_str(bad).unwrap_err();
        assert!(
            format!("{error}").contains("acl_unlisted"),
            "틀린 값을 받아들였거나 키를 알리지 않았습니다: {bad} -> {error}"
        );
    }
}

#[test]
/// Without an allow list every client is accepted, so nothing is hidden; staying silent would
/// hide that probes still get answers.
fn acl_unlisted_drop_without_allow_list_is_advised() {
    let mentions = |cfg: &Config| {
        cfg.advisories()
            .iter()
            .any(|line| line.contains("acl_unlisted"))
    };
    let open = Config::from_toml_str("acl_allow = []\nacl_unlisted = \"drop\"\n").unwrap();
    assert!(open.acl_default_allow());
    assert!(mentions(&open), "{:?}", open.advisories());

    let closed = Config::from_toml_str("acl_unlisted = \"drop\"\n").unwrap();
    assert!(
        !closed.acl_default_allow(),
        "대조군이 무효입니다: 기본 허용 목록이 있어야 합니다"
    );
    assert!(!mentions(&closed), "{:?}", closed.advisories());
}

#[test]
/// A MAC address allows no client, but a release took one there, so the config still loads.
fn a_mac_address_in_the_allow_list_is_advised() {
    let advised = |toml: &str| {
        Config::from_toml_str(toml)
            .unwrap()
            .advisories()
            .iter()
            .any(|line| line.contains("`acl_allow_ids` has the MAC address"))
    };
    assert!(advised("acl_allow_ids = [\"AA-BB-CC-DD-EE-0F\"]\n"));
    assert!(
        !advised("acl_allow_ids = [\"mtls:04ab\"]\nacl_deny_ids = [\"AA-BB-CC-DD-EE-0F\"]\n"),
        "대조군이 무효입니다: 인증서 신원과 거부 목록의 MAC 주소에는 경고하지 않아야 합니다"
    );
}

#[test]
fn mac_addresses_anywhere_turn_on_mac_lookup() {
    let matches = |toml: &str| Config::from_toml_str(toml).unwrap().matches_by_mac();
    assert!(matches(
        "[[clients]]\nname = \"tv\"\nmac = [\"aa:bb:cc:dd:ee:0f\"]\n"
    ));
    assert!(matches(
        "[[clients]]\nname = \"tv\"\nclient_ids = [\"AA-BB-CC-DD-EE-0F\"]\n"
    ));
    assert!(matches(
        "[[views]]\nname = \"home\"\nclients = [\"aa:bb:cc:dd:ee:0f\"]\nlocal_a = [[\"nas.home.example\", \"192.0.2.20\"]]\n"
    ));
    assert!(matches("acl_deny_ids = [\"AA-BB-CC-DD-EE-0F\"]\n"));
    assert!(
        !matches(
            "acl_allow_ids = [\"aa:bb:cc:dd:ee:0f\"]\n[[clients]]\nname = \"tv\"\nids = [\"192.0.2.0/24\"]\nclient_ids = [\"mtls:04ab\"]\n"
        ),
        "대조군이 무효입니다: 맞출 MAC 주소가 없으면 이웃 표가 필요 없습니다"
    );
}

const TOKEN_ID: &str = "token:e0d4e7c8b47e1e3af0e3dbc0e7d60b2e0e3bc5d1cf5a0e5b4ad7d12c2b2b3f15";

#[test]
/// The error names where the ID is, never what it is: someone who wrote the token itself there
/// would otherwise see it in the log.
fn a_malformed_token_identity_is_refused_wherever_it_is_listed() {
    let raw = "token:000102030405060708090a0b0c0d0e0f";
    for (toml, place) in [
        (format!("acl_allow_ids = [\"{TOKEN_ID}\", \"{raw}\"]\n"), "acl_allow_ids[1]"),
        (format!("acl_deny_ids = [\"{raw}\"]\n"), "acl_deny_ids[0]"),
        (
            format!("[[clients]]\nname = \"tv\"\nclient_ids = [\"{raw}\"]\n"),
            ".client_ids[0]",
        ),
        (
            format!("[[views]]\nname = \"home\"\nclients = [\"192.0.2.0/24\", \"{raw}\"]\nlocal_a = [[\"nas.home.example\", \"192.0.2.20\"]]\n"),
            ".clients[1]",
        ),
    ] {
        let error = Config::from_toml_str(&toml).unwrap_err().to_string();
        assert!(error.contains(place), "{error}");
        assert!(!error.contains(raw), "오류에 값을 적지 않아야 합니다: {error}");
    }
    assert!(
        Config::from_toml_str(&format!(
            "[[clients]]\nname = \"tv\"\nclient_ids = [\"{}\", \"mtls:04ab\"]\n",
            TOKEN_ID.to_ascii_uppercase()
        ))
        .is_ok(),
        "대조군이 무효입니다: 대문자로 적은 토큰 신원과 인증서 신원은 받아야 합니다"
    );
}

#[test]
fn a_token_no_client_lists_is_advised() {
    let advised = |toml: &str| {
        Config::from_toml_str(toml)
            .unwrap()
            .advisories()
            .iter()
            .any(|line| line.contains("which no client lists"))
    };
    let client = format!("[[clients]]\nname = \"tv\"\nclient_ids = [\"{TOKEN_ID}\"]\n");
    let allowed = format!("acl_allow_ids = [\"{TOKEN_ID}\"]\n");
    let viewed = format!("[[views]]\nname = \"home\"\nclients = [\"{TOKEN_ID}\"]\nlocal_a = [[\"nas.home.example\", \"192.0.2.20\"]]\n");
    assert!(advised(&allowed));
    assert!(advised(&viewed));
    assert!(
        !advised(&format!("{allowed}{viewed}{client}")),
        "대조군이 무효입니다: 클라이언트 항목이 나열한 토큰에는 권고하지 않아야 합니다"
    );
}
