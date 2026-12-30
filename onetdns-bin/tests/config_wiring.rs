//! Each config key must be wired to behavior. Being in `KEYS` with dashboard text proves nothing:
//! a key nobody reads has both.
//!
//! A key counts as read when its field is read outside the config crate's key table, or by real
//! logic such as validation in the settings module. The table, the readers that fill it and the
//! effective config only move values around, so they are not counted.

mod common;

use common::{production_files, read, root, rust_sources};

fn dead_fields<'a>(fields: &[&'a str], external: &str, logic: &str) -> Vec<&'a str> {
    fields
        .iter()
        .copied()
        .filter(|field| {
            !external.contains(&format!(".{field}")) && !logic.contains(&format!("self.{field}"))
        })
        .collect()
}

#[test]
fn every_config_key_is_wired_to_behavior() {
    let config = root().join("crates/onetdns-config/src");
    let settings = rust_sources(&["crates/onetdns-config/src/settings.rs"]);
    let table: Vec<_> = ["key.rs", "keys.rs", "schema.rs", "schema/copy.rs"]
        .into_iter()
        .map(|file| config.join(file))
        .chain(settings.iter().cloned())
        .collect();
    let fields: Vec<&str> = onetdns_config::KEYS.iter().map(|key| key.name).collect();

    let external: String = production_files(&["onetdns-bin", "crates"])
        .into_iter()
        .filter(|path| !table.contains(path))
        .map(|path| read(&path))
        .collect::<Vec<_>>()
        .join("\n");
    let logic: String = settings
        .iter()
        .map(|path| read(path))
        .collect::<Vec<_>>()
        .join("\n")
        .lines()
        .filter(|line| line.contains("self."))
        .collect::<Vec<_>>()
        .join("\n");

    let dead = dead_fields(&fields, &external, &logic);
    assert!(
        dead.is_empty(),
        "아무도 읽지 않는 설정 키가 있습니다. 동작에 연결하거나 키를 지우십시오: {dead:?}"
    );
}

/// A fake key in the real table would break the build, so the predicate is tested alone;
/// without this, the test above could pass forever unnoticed.
#[test]
fn the_check_actually_finds_an_unread_key() {
    let fields = ["used_key", "never_read"];
    let external = "if cfg.used_key { act(); }";
    assert_eq!(dead_fields(&fields, external, ""), ["never_read"]);

    // Logic in the settings module counts as a read.
    let dead = dead_fields(&fields, external, "if self.never_read { reject(); }");
    assert!(dead.is_empty(), "논리에서 읽는 키를 죽었다고 봤습니다");
}
