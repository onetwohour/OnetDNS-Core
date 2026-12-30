use super::*;

#[test]
fn client_block_crud_helpers() {
    let (block, name) = client_block_from_json(
        "{\"name\":\"kid\",\"ids\":[\"192.168.1.5/32\"],\"tags\":[\"child\"],\"disable_filtering\":false}",
    )
    .unwrap();
    assert_eq!(name, "kid");
    assert!(block.contains("[[clients]]"));
    assert!(block.contains("name = \"kid\""));
    assert!(block.contains("ids = [\"192.168.1.5/32\"]"));
    assert!(block.contains("tags = [\"child\"]"));
    assert!(!block.contains("disable_filtering"), "false 필드는 생략");
    assert!(
        !block.contains("safe_search"),
        "보내지 않은 값은 전역 설정을 따름"
    );
    let (off, _) = client_block_from_json("{\"name\":\"k\",\"safe_search\":false}").unwrap();
    assert!(
        off.contains("safe_search = false\n"),
        "끈 안전 검색을 전역 설정에 맡겼습니다: {off}"
    );
    assert!(
        client_block_from_json("{\"ids\":[]}").is_err(),
        "name 없으면 에러"
    );

    let base = "listen = [\"0.0.0.0:53\"]\n";
    let full = format!("{base}{block}");
    assert!(onetdns_config::Config::from_toml_str(&full).is_ok());
    let removed = remove_client_block(&full, "kid").unwrap();
    assert!(!removed.contains("name = \"kid\""));
    assert!(removed.contains("listen"));
    assert!(onetdns_config::Config::from_toml_str(&removed).is_ok());
    assert!(
        remove_client_block(base, "ghost").is_none(),
        "없는 이름 → None"
    );
}

#[test]
fn only_the_named_client_blocks_go() {
    let text = "[[clients]]\nname = \"a\"\n\n[[clients]]\nname = \"b\"\n\n[[views]]\nname = \"a\"\n\n[[clients]]\nname = \"a\"\nids = [\"10.0.0.1\"]\n";
    let out = remove_client_block(text, "a").unwrap();
    assert_eq!(out.matches("[[clients]]").count(), 1, "{out}");
    assert!(out.contains("[[clients]]\nname = \"b\"\n"), "{out}");
    assert!(out.contains("[[views]]\nname = \"a\"\n"), "{out}");
    assert!(!out.contains("10.0.0.1"), "{out}");
    assert!(remove_client_block(text, "c").is_none());
}

#[test]
fn remove_client_block_matches_escaped_name() {
    let name = "a\"b\\c";
    let block = format!("[[clients]]\nname = {}\n", toml_quote(name));
    let full = format!("listen = [\"0.0.0.0:53\"]\n{block}");
    assert!(onetdns_config::Config::from_toml_str(&full).is_ok());
    let removed = remove_client_block(&full, name).expect("escape된 이름 삭제");
    assert!(!removed.contains("[[clients]]"));
    assert!(removed.contains("listen"));
}

const TWO_CLIENTS: &str = "[[clients]]\nname = \"a\"\n# 아이 방\nids = [\"10.0.0.0/8\"]\n\n[[clients]]\nname = \"b\"\nids = [\"10.1.0.0/16\"]\n";

#[test]
/// The first entry a client matches decides its policy.
fn turning_filtering_off_leaves_the_client_entry_in_place() {
    let off = update_client_disable(TWO_CLIENTS, "a", true).unwrap();
    assert_eq!(
        off,
        "[[clients]]\nname = \"a\"\n# 아이 방\nids = [\"10.0.0.0/8\"]\ndisable_filtering = true\n\n[[clients]]\nname = \"b\"\nids = [\"10.1.0.0/16\"]\n"
    );
    assert_eq!(
        update_client_disable(&off, "a", false).unwrap(),
        TWO_CLIENTS
    );
    assert!(update_client_disable(TWO_CLIENTS, "c", true).is_err());
}

#[test]
fn a_client_id_is_listed_and_unlisted_in_place() {
    let token = "token:".to_string() + &"a".repeat(64);
    let listed = add_client_id(TWO_CLIENTS, "b", &token).unwrap();
    let listed = add_client_id(&listed, "a", "mtls:04ab").unwrap();
    let listed = add_client_id(&listed, "a", &token.to_ascii_uppercase()).unwrap();
    let cfg = Config::from_toml_str(&listed).unwrap();
    let ids: Vec<_> = cfg.clients.iter().map(|c| c.client_ids.clone()).collect();
    assert_eq!(
        ids,
        [
            vec!["mtls:04ab".to_string(), token.to_ascii_uppercase()],
            vec![token.clone()]
        ]
    );
    assert!(listed.contains("# 아이 방"), "{listed}");

    let (unlisted, count) = remove_client_id(&listed, &token).unwrap();
    assert_eq!(
        count, 2,
        "표기와 상관없이 나열한 항목에서 모두 빠져야 합니다"
    );
    let cfg = Config::from_toml_str(&unlisted).unwrap();
    assert_eq!(cfg.clients[0].client_ids, ["mtls:04ab"]);
    assert!(
        !unlisted.contains("client_ids = []"),
        "마지막 ID 가 빠지면 키도 빠져야 합니다: {unlisted}"
    );
    assert_eq!(remove_client_id(&unlisted, &token).unwrap().1, 0);
    assert!(add_client_id(TWO_CLIENTS, "c", &token).is_err());
}

#[test]
fn a_new_hardware_address_takes_the_place_of_the_old_one() {
    let text = "[[clients]]\nname = \"a\"\n# 아이 방\nmac = [\"AA-BB-CC-DD-EE-0F\", \"02:00:00:00:00:01\"]\nclient_ids = [\"aa:bb:cc:dd:ee:0f\", \"mtls:04ab\"]\n\n[[clients]]\nname = \"b\"\nmac = [\"aa:bb:cc:dd:ee:0f\"]\n";
    let (from, to) = ([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f], [0xda, 0, 0, 0, 0, 2]);
    let replaced = replace_client_mac(text, "a", from, to).unwrap();
    let cfg = Config::from_toml_str(&replaced).unwrap();
    assert_eq!(
        cfg.clients[0].mac,
        ["da:00:00:00:00:02", "02:00:00:00:00:01"]
    );
    assert_eq!(
        cfg.clients[0].client_ids,
        ["da:00:00:00:00:02", "mtls:04ab"]
    );
    assert_eq!(
        cfg.clients[1].mac,
        ["aa:bb:cc:dd:ee:0f"],
        "다른 항목은 그대로 두어야 합니다"
    );
    assert!(replaced.contains("# 아이 방"), "{replaced}");

    let merged = replace_client_mac(&replaced, "a", [0x02, 0, 0, 0, 0, 1], to).unwrap();
    assert_eq!(
        Config::from_toml_str(&merged).unwrap().clients[0].mac,
        ["da:00:00:00:00:02"],
        "이미 적힌 주소로 바꾸면 하나만 남아야 합니다"
    );
    assert!(replace_client_mac(text, "c", from, to).is_err());
    assert!(
        replace_client_mac(text, "a", [0x06, 0, 0, 0, 0, 9], to).is_err(),
        "적히지 않은 주소는 바꿀 수 없어야 합니다"
    );
}

#[test]
fn a_new_password_hash_replaces_the_password_even_after_a_last_line_without_a_newline() {
    let text = "[[users]]\nname = \"admin\"\npassword = \"plain\"\nrole = \"admin\"";
    let out = rewrite_user_password_hash(text, "admin", "$argon2id$x").unwrap();
    assert_eq!(
        out,
        "[[users]]\nname = \"admin\"\nrole = \"admin\"\npassword_hash = \"$argon2id$x\"\n"
    );
    assert!(rewrite_user_password_hash(text, "ghost", "h").is_err());
}

#[test]
/// The reader takes an inline array as the same entries, ahead of any written as tables.
fn inline_entries_are_edited_as_tables() {
    let text = "clients = [{ ids = [\"10.0.0.0/8\"], name = \"a\" }, { name = \"b\" }] # 집\n\n[[clients]]\nname = \"c\"\n";
    let off = update_client_disable(text, "b", true).unwrap();
    let cfg = Config::from_toml_str(&off).unwrap();
    let clients: Vec<_> = cfg
        .clients
        .iter()
        .map(|c| (c.name.as_str(), c.ids.len(), c.disable_filtering))
        .collect();
    assert_eq!(
        clients,
        [("a", 1, false), ("b", 0, true), ("c", 0, false)],
        "{off}"
    );
    assert!(
        off.contains("[[clients]]\nname = \"a\"\nids = [\"10.0.0.0/8\"]\n"),
        "{off}"
    );
    let removed = remove_client_block(text, "a").unwrap();
    let names: Vec<_> = Config::from_toml_str(&removed)
        .unwrap()
        .clients
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(names, ["b", "c"], "{removed}");
    assert!(remove_client_block(text, "d").is_none());

    let users = "users = [{ name = \"admin\", password_hash = \"h\", role = \"admin\" }]\n";
    assert!(
        append_user_block(users, "second", "h").is_err(),
        "계정이 있는데 첫 계정을 또 만들었습니다"
    );
    let changed = rewrite_user_password_hash(users, "admin", "new").unwrap();
    assert!(changed.contains("password_hash = \"new\""), "{changed}");
}

#[test]
/// The filter reads every spelling of a name as one rule, and only the last of them applies. A
/// rule left behind would answer again once the new one is deleted.
fn a_rewrite_replaces_every_rule_for_its_name() {
    let text = "[[rewrites]]\n# 공유기\ndomain = \"Router.Home.\"\nanswer = \"192.0.2.1\"\n\n[[rewrites]]\ndomain = \"*.router.home\"\nanswer = \"192.0.2.2\"\n\n[[rewrites]]\n# NAS\ndomain = \"nas.home\"\nanswer = \"192.0.2.3\"\n\n[[rewrites]]\ndomain = \"router.home\"\nanswer = \"192.0.2.4\"\n";
    let (set, replaced) = set_rewrite(text, "router.home", Some("192.0.2.9")).unwrap();
    assert_eq!(replaced, 2);
    assert_eq!(
        set,
        "[[rewrites]]\n# 공유기\ndomain = \"router.home\"\nanswer = \"192.0.2.9\"\n\n[[rewrites]]\ndomain = \"*.router.home\"\nanswer = \"192.0.2.2\"\n\n[[rewrites]]\n# NAS\ndomain = \"nas.home\"\nanswer = \"192.0.2.3\"\n\n"
    );

    let (removed, count) = set_rewrite(&set, "ROUTER.home", None).unwrap();
    assert_eq!(count, 1);
    assert!(removed.contains("# NAS"), "{removed}");
    let (added, replaced) = set_rewrite(&removed, "new.home", Some("192.0.2.5")).unwrap();
    assert_eq!(replaced, 0);
    let rules: Vec<_> = Config::from_toml_str(&added)
        .unwrap()
        .rewrites
        .into_iter()
        .map(|rule| (rule.domain, rule.answer))
        .collect();
    let rule = |domain: &str, answer: &str| (domain.to_string(), answer.to_string());
    assert_eq!(
        rules,
        [
            rule("*.router.home", "192.0.2.2"),
            rule("nas.home", "192.0.2.3"),
            rule("new.home", "192.0.2.5"),
        ]
    );
}

#[test]
fn rewrites_without_tables_stay_one_array() {
    let (first, _) = set_rewrite("cache_size = 4096\n", "a.home", Some("192.0.2.1")).unwrap();
    let (second, _) = set_rewrite(&first, "b.home", Some("192.0.2.2")).unwrap();
    let (out, removed) = set_rewrite(&second, "A.home.", None).unwrap();
    assert_eq!(removed, 1);
    assert_eq!(
        out,
        "cache_size = 4096\nrewrites = [{ domain = \"b.home\", answer = \"192.0.2.2\" }]\n"
    );
    assert_eq!(set_rewrite(&out, "a.home", None).unwrap().1, 0);
}
