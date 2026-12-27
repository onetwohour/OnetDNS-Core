use super::*;

#[test]
/// A profile after the last one with upstreams of its own sends no client anywhere new.
fn the_list_marks_the_entries_that_route_queries() {
    let cfg = onetdns_config::Config::from_toml_str(
        "[[clients]]\nname = \"a\"\nids = [\"10.0.0.1/32\"]\n\
         [[clients]]\nname = \"b\"\nids = [\"10.0.0.2/32\"]\nupstreams = [\"192.0.2.53\"]\n\
         [[clients]]\nname = \"c\"\nids = [\"10.0.0.3/32\"]\n",
    )
    .unwrap();
    let list = onetdns_core::json::parse(&clients_json(&cfg, &[])).unwrap();
    let routing: Vec<Option<bool>> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.get("routing").and_then(|value| value.as_bool()))
        .collect();
    assert_eq!(routing, [Some(true), Some(true), Some(false)]);
}

#[test]
fn a_client_change_names_the_client_and_at_least_one_change() {
    let pair = ([0xda, 0xa1, 0x19, 0, 0, 1], [0x06, 0xa1, 0x19, 0, 0, 2]);
    let change = ClientChange::parse(
        r#"{"name":" kid ","mac":"DA-A1-19-00-00-01","new_mac":"06:a1:19:00:00:02"}"#,
    )
    .unwrap();
    assert_eq!(
        (change.name.as_str(), change.disable, change.mac),
        ("kid", None, Some(pair))
    );
    let change = ClientChange::parse(r#"{"name":"kid","disable_filtering":true}"#).unwrap();
    assert_eq!((change.disable, change.mac), (Some(true), None));

    for body in [
        "not json",
        r#"{"disable_filtering":true}"#,
        r#"{"name":"kid"}"#,
        r#"{"name":"kid","disable_filtering":"yes"}"#,
        r#"{"name":"kid","mac":"da:a1:19:00:00:01"}"#,
        r#"{"name":"kid","mac":"da:a1:19:00:00:01","new_mac":"DA-A1-19-00-00-01"}"#,
        r#"{"name":"kid","mac":"da:a1:19:00:00:01","new_mac":"ff:ff:ff:ff:ff:ff"}"#,
        r#"{"name":"kid","mac":"da:a1:19:00:00:01","new_mac":"00:00:00:00:00:00"}"#,
        r#"{"name":"kid","mac":"da:a1:19:00:00:01","new_mac":"kid"}"#,
    ] {
        assert!(ClientChange::parse(body).is_err(), "{body}");
    }
}

#[test]
fn both_changes_apply_in_one_edit_or_neither_does() {
    let text = "[[clients]]\nname = \"kid\"\nmac = [\"da:a1:19:00:00:01\"]\n";
    let change = |mac: &str| {
        ClientChange::parse(&format!(
            r#"{{"name":"kid","disable_filtering":true,"mac":"{mac}","new_mac":"06:a1:19:00:00:02"}}"#
        ))
        .unwrap()
    };
    let changed = change("da:a1:19:00:00:01").apply(text).unwrap();
    let cfg = onetdns_config::Config::from_toml_str(&changed).unwrap();
    assert!(cfg.clients[0].disable_filtering);
    assert_eq!(cfg.clients[0].mac, ["06:a1:19:00:00:02"]);
    assert!(
        change("06:00:00:00:00:09").apply(text).is_err(),
        "적히지 않은 주소를 바꾸려는 요청은 필터링 설정도 바꾸지 않아야 합니다"
    );
}
