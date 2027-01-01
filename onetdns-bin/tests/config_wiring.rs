//! The configuration crate only moves values, apart from what its settings decide from them.

mod common;

use std::collections::HashSet;
use std::path::PathBuf;

use common::{code_alone, production_files, read, root, rust_sources};

fn dead_fields<'a>(fields: &[&'a str], external: &str, logic: &str) -> Vec<&'a str> {
    let read: HashSet<&str> = named_after(".", external)
        .chain(named_after("self.", logic))
        .collect();
    let dead = |field: &&str| !read.contains(field);
    fields.iter().copied().filter(dead).collect()
}

fn named_after<'a>(mark: &'a str, source: &'a str) -> impl Iterator<Item = &'a str> {
    source.split(mark).skip(1).map(|rest| {
        let ends = |ch: char| !ch.is_alphanumeric() && ch != '_';
        &rest[..rest.find(ends).unwrap_or(rest.len())]
    })
}

fn joined(files: impl IntoIterator<Item = PathBuf>) -> String {
    files
        .into_iter()
        .map(|path| code_alone(&read(&path)))
        .collect()
}

#[test]
fn every_config_key_is_wired_to_behavior() {
    let config = root().join("crates/onetdns-config/src");
    let settings = rust_sources(&["crates/onetdns-config/src/settings.rs"]);
    let others = production_files(&["onetdns-bin", "crates"]);
    let others = others.into_iter().filter(|path| !path.starts_with(&config));

    let fields: Vec<&str> = onetdns_config::KEYS.iter().map(|key| key.name).collect();
    let dead = dead_fields(&fields, &joined(others), &joined(settings));
    assert!(
        dead.is_empty(),
        "아무도 읽지 않는 설정 키가 있습니다. 동작에 연결하거나 키를 지우십시오: {dead:?}"
    );
}

#[test]
fn the_check_actually_finds_an_unread_key() {
    let fields = ["used_key", "never_read"];
    let external = "if cfg.used_key { act(); }";
    assert_eq!(dead_fields(&fields, external, ""), ["never_read"]);

    let longer = "cfg.used_key; cfg.never_read_name";
    assert_eq!(dead_fields(&fields, longer, ""), ["never_read"]);

    // Logic in the settings module counts as a read.
    let dead = dead_fields(&fields, external, "if self.never_read { reject(); }");
    assert!(dead.is_empty(), "논리에서 읽는 키를 죽었다고 봤습니다");
}
