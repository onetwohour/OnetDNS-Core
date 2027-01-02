mod common;

use common::{collect, read, rel, root};
use std::collections::BTreeMap;

const LIMIT: usize = 1500;

/// Dictionaries grow with what they list, so they have no limit.
const DATA: &[&str] = &[
    "crates/onetdns-config/src/schema/copy.rs",
    "crates/onetdns-control/dashboard/i18n/en.js",
    "crates/onetdns-control/dashboard/i18n/ja.js",
    "crates/onetdns-control/dashboard/i18n/ko.js",
    "crates/onetdns-control/dashboard/i18n/zh.js",
];

const ROOTS: &[&str] = &["benchmarks", "crates", "onetdns-bin", "tools"];
const EXTENSIONS: &[&str] = &["html", "js", "ps1", "py", "rs", "sh"];

#[derive(Debug, PartialEq)]
enum Breach {
    Long(usize),
    Gone,
}

fn lengths() -> BTreeMap<String, usize> {
    let repo = root();
    let mut files = Vec::new();
    for base in ROOTS {
        for extension in EXTENSIONS {
            collect(&repo.join(base), extension, &mut files);
        }
    }
    files
        .iter()
        .map(|path| (rel(path), read(path).lines().count()))
        .collect()
}

fn breaches(
    lengths: &BTreeMap<String, usize>,
    limit: usize,
    data: &[&str],
) -> Vec<(String, Breach)> {
    let mut found: Vec<(String, Breach)> = lengths
        .iter()
        .filter(|&(file, &lines)| lines > limit && !data.contains(&file.as_str()))
        .map(|(file, &lines)| (file.clone(), Breach::Long(lines)))
        .collect();
    for file in data.iter().filter(|file| !lengths.contains_key(**file)) {
        found.push((file.to_string(), Breach::Gone));
    }
    found
}

fn explain(file: &str, breach: &Breach) -> String {
    match breach {
        Breach::Long(lines) => {
            format!("{file}: {lines}줄로 상한 {LIMIT}줄을 넘습니다. 책임별로 나누십시오")
        }
        Breach::Gone => format!("{file}: 파일이 없습니다. DATA 에서 지우십시오"),
    }
}

#[test]
fn files_stay_within_their_length() {
    let found: Vec<String> = breaches(&lengths(), LIMIT, DATA)
        .iter()
        .map(|(file, breach)| explain(file, breach))
        .collect();
    assert!(
        found.is_empty(),
        "파일 길이 규칙을 어겼습니다:\n  - {}",
        found.join("\n  - ")
    );
}

#[test]
fn each_length_rule_catches_its_case() {
    let lengths: BTreeMap<String, usize> = [
        ("fits.rs", 10),
        ("listed/data.js", 99),
        ("long.rs", 11),
        ("longer.rs", 23),
        ("other/data.js", 99),
    ]
    .into_iter()
    .map(|(file, lines)| (file.to_string(), lines))
    .collect();
    let expected = [
        ("long.rs", Breach::Long(11)),
        ("longer.rs", Breach::Long(23)),
        ("other/data.js", Breach::Long(99)),
        ("gone.js", Breach::Gone),
    ]
    .map(|(file, breach)| (file.to_string(), breach));
    let data = ["listed/data.js", "gone.js"];
    assert_eq!(breaches(&lengths, 10, &data), expected);
}
