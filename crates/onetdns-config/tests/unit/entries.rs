use super::*;
use crate::keys::Config;

#[test]
fn client_lists_read_names_and_the_rule_spelling_of_names() {
    let client = ClientConfig {
        block: [
            "ads.example",
            " *.track.example ",
            "||Spy.Example^",
            "@@||ok.example^",
            "||prefix.example",
            "||x.example^$important",
            "/ads/",
        ]
        .map(String::from)
        .to_vec(),
        allow: [
            "safe.example",
            "@@||ok.example^",
            "||fine.example^",
            "@@/ok/",
        ]
        .map(String::from)
        .to_vec(),
        ..Default::default()
    };
    assert_eq!(
        client.blocked_domains().collect::<Vec<_>>(),
        ["ads.example", "track.example", "Spy.Example"],
        "차단 목록의 예외 표기, ^ 로 끝나지 않는 규칙, 수식어, 정규식은 도메인으로 읽지 않아야 합니다"
    );
    assert_eq!(
        client.allowed_domains().collect::<Vec<_>>(),
        ["safe.example", "ok.example", "fine.example"],
        "허용 목록은 예외 표기도 도메인으로 읽어야 합니다"
    );
}

#[test]
fn wasm_plugins_accepts_paths_and_tables() {
    let cfg = Config::from_toml_str(
        "upstreams = [\"1.1.1.1\"]\n\
         wasm_plugins = [\n\
           \"a.wasm\",\n\
           { path = \"b.wasm\", name = \"guard\", fail_mode = \"open\" },\n\
         ]\n",
    )
    .unwrap();
    assert_eq!(cfg.wasm_plugins.len(), 2);
    assert_eq!(cfg.wasm_plugins[0].path, PathBuf::from("a.wasm"));
    assert_eq!(cfg.wasm_plugins[0].fail_mode, None);
    assert_eq!(cfg.wasm_plugins[1].name.as_deref(), Some("guard"));
    assert_eq!(cfg.wasm_plugins[1].fail_mode.as_deref(), Some("open"));
}

#[test]
fn wasm_plugins_invalid_entries_rejected() {
    for text in [
        "wasm_plugins = [1]\n",
        "wasm_plugins = [\"\"]\n",
        "wasm_plugins = [{ name = \"x\" }]\n",
        "wasm_plugins = [{ path = \"a.wasm\", oops = 1 }]\n",
        "wasm_plugins = [{ path = \"a.wasm\", fail_mode = \"whatever\" }]\n",
    ] {
        assert!(
            Config::from_toml_str(&format!("upstreams = [\"1.1.1.1\"]\n{text}")).is_err(),
            "거부해야 함: {text:?}"
        );
    }
}

#[test]
fn wasm_failure_modes_accept_only_current_spellings() {
    for mode in ["open", "closed-block", "closed-refuse"] {
        let text = format!("wasm_fail_mode = \"{mode}\"\n");
        assert!(Config::from_toml_str(&text).is_ok(), "mode={mode}");
    }
    for mode in ["closed", "closed_block", "closed_refuse", "block", "refuse"] {
        let text = format!("wasm_fail_mode = \"{mode}\"\n");
        assert!(Config::from_toml_str(&text).is_err(), "mode={mode}");
    }
}

#[test]
fn dynamic_record_modes_accept_only_canonical_names() {
    for mode in ["random", "weighted", "round_robin", "failover"] {
        let value = if mode == "weighted" {
            "192.0.2.1|1"
        } else {
            "192.0.2.1"
        };
        let text = format!(
            "dynamic_records = [{{ name = \"pool.example\", mode = \"{mode}\", values = [\"{value}\"] }}]\n"
        );
        assert!(Config::from_toml_str(&text).is_ok(), "{mode}");
    }
    for removed_alias in ["roundrobin", "ifportup"] {
        let text = format!(
            "dynamic_records = [{{ name = \"pool.example\", mode = \"{removed_alias}\", values = [\"192.0.2.1\"] }}]\n"
        );
        assert!(Config::from_toml_str(&text).is_err(), "{removed_alias}");
    }
}

#[test]
fn service_schedule_days_accept_only_canonical_names() {
    for day in ["sun", "mon", "tue", "wed", "thu", "fri", "sat", "all"] {
        let text = format!(
            "service_schedule = [{{ days = [\"{day}\"], start = \"08:00\", end = \"09:00\" }}]\n"
        );
        assert!(Config::from_toml_str(&text).is_ok(), "{day}");
    }
    for removed_alias in ["sunday", "monday", "daily", "everyday"] {
        let text = format!(
            "service_schedule = [{{ days = [\"{removed_alias}\"], start = \"08:00\", end = \"09:00\" }}]\n"
        );
        assert!(Config::from_toml_str(&text).is_err(), "{removed_alias}");
    }
}

#[test]
fn a_schedule_time_out_of_range_is_refused() {
    for (start, end) in [
        ("24:00", "09:00"),
        ("08:60", "09:00"),
        ("08:00", "65535:65535"),
    ] {
        let text = format!(
            "service_schedule = [{{ days = [\"all\"], start = \"{start}\", end = \"{end}\" }}]\n"
        );
        assert!(Config::from_toml_str(&text).is_err(), "{start}-{end}");
    }
}

#[test]
fn a_schedule_and_a_policy_rule_read_the_same_windows() {
    let window = |days, start_min, end_min| TimeWindow {
        days,
        start_min,
        end_min,
    };
    let days = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
    let each = days.iter().enumerate();
    let each = each.map(|(at, day)| (format!("\"{day}\""), 1 << at));
    let more = [("\"sat\", \"mon\"".to_string(), 0b100_0010)];
    for (days, bits) in each.chain(more) {
        let when = format!("days = [{days}], start = \"22:00\", end = \" 02:30\"");
        let text = format!(
            "service_schedule = [{{ {when} }}]\npolicy = [{{ action = \"block\", {when} }}]\n"
        );
        let cfg = Config::from_toml_str(&text).unwrap();
        let read = window(bits, 22 * 60, 150);
        assert_eq!(cfg.service_schedule[0].window(), Some(read), "{days}");
        assert_eq!(cfg.policy[0].window(), Ok(Some(read)), "{days}");
    }
}

#[test]
fn a_policy_rule_without_days_or_times_holds_on_every_day_or_all_day() {
    let rule = |days: &[&str], start: Option<&str>, end: Option<&str>| {
        let rule = PolicyRule {
            days: days.iter().map(ToString::to_string).collect(),
            start: start.map(Into::into),
            end: end.map(Into::into),
            ..Default::default()
        };
        let window = rule.window();
        window.map(|window| window.map(|w| (w.days, w.start_min, w.end_min)))
    };
    let (from, to) = (Some("08:00"), Some("09:00"));
    assert_eq!(rule(&[], None, None), Ok(None));
    assert_eq!(rule(&[], from, to), Ok(Some((0x7f, 480, 540))));
    assert_eq!(rule(&["mon"], None, None), Ok(Some((0b10, 0, 1_440))));
    for (days, start, end) in [
        (&["bogus"][..], from, to),
        (&["mon", "bogus"], from, to),
        (&[], from, None),
        (&[], None, to),
        (&[], from, from),
        (&[], Some("24:00"), to),
    ] {
        assert!(
            rule(days, start, end).is_err(),
            "{days:?} {start:?} {end:?}"
        );
    }
}
