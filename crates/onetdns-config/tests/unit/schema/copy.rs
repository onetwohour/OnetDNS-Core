use super::*;

use std::collections::BTreeMap;

use crate::key::Kind;
use crate::KEYS;

/// Filler that describes nothing.
const GENERIC_PHRASES: &[&str] = &[
    "관련 보안",
    "이 설정에 대한 설명",
    "Value, address, or path used by",
    "Review the security and performance impact",
    "この設定の説明",
    "用途と影響を確認",
];

/// Korean terms the settings screen no longer uses. 업스트림 stays: the key is upstream_urls, and
/// another word on screen would not match what the reader wrote.
const DEPRECATED_KO: &[&str] = &["리스너", "프리페치", "스테일", "롤백", "세대 교체"];

/// Words that show a label was copied from the variable name.
const GENERATED_EN: &[&str] = &[
    "Secs",
    "Pct",
    "Inflight",
    "Synthall",
    "Nxdomain",
    "Aaaa",
    "Ratelimit",
    "Ids",
    "Nsid",
    "Zonemd",
    "Dnssec",
    "Cname",
    "Dname",
    "Lmdb",
    "Etcd",
    "Mtu",
    "Querylog",
];

/// English variable fragments left in Japanese labels.
const GENERATED_JA: &[&str] = &[
    "secs",
    "pct",
    "inflight",
    "synthall",
    "blocklists",
    "allowlists",
    "recursive",
    "probe",
    "backoff",
    "blocked",
    "search",
    "aaaa",
    "bogus",
    "needed",
    "priv",
    "empty",
    "track",
    "rule",
    "rewrites",
    "service",
    "ratelimit",
    "val",
    "rfc5011",
    "trust",
    "minimisation",
    "harden",
    "recurse",
    "split",
    "dir",
    "db",
    "keys",
    "check",
    "reject",
    "absence",
    "enable",
    "tokens",
    "clients",
    "querylog",
];

/// Each language with its label and description.
fn texts(copy: &FieldCopy) -> [(&'static str, &'static str, &'static str); 4] {
    [
        ("ko", copy.label_ko, copy.description_ko),
        ("en", copy.label_en, copy.description_en),
        ("ja", copy.label_ja, copy.description_ja),
        ("zh", copy.label_zh, copy.description_zh),
    ]
}

fn has_hangul(text: &str) -> bool {
    text.chars().any(|c| ('가'..='힣').contains(&c))
}

/// Whole ASCII words only.
fn has_word(text: &str, words: &[&str]) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| words.contains(&word))
}

fn is_one_sentence(text: &str) -> bool {
    let body = text.trim_end_matches(['.', '。']);
    !body.contains(". ") && !body.contains('。')
}

#[test]
fn every_field_has_exactly_one_copy_entry() {
    for key in KEYS {
        let rows = FIELD_COPY.iter().filter(|copy| copy.key == key.name);
        assert_eq!(rows.count(), 1, "{}", key.name);
    }
    assert_eq!(FIELD_COPY.len(), KEYS.len(), "없는 키의 문구가 있습니다");
}

#[test]
fn every_enum_value_has_a_label() {
    let mut declared = 0;
    for key in KEYS {
        let Kind::Enum(values) = key.kind() else {
            continue;
        };
        for value in values {
            let labels = ENUM_LABELS
                .iter()
                .filter(|(of, name, _)| (of, name) == (&key.name, value));
            assert_eq!(labels.count(), 1, "{}={value}", key.name);
            assert!(!value.contains('('), "값에 설명이 섞여 있습니다: {value}");
        }
        declared += values.len();
    }
    assert_eq!(
        ENUM_LABELS.len(),
        declared,
        "없는 값의 표시 이름이 있습니다"
    );
}

#[test]
fn every_copy_is_specific_enough() {
    let mut bad = Vec::new();
    for copy in FIELD_COPY {
        for (language, label, description) in texts(copy) {
            let retired = match language {
                "ko" => DEPRECATED_KO
                    .iter()
                    .any(|term| label.contains(term) || description.contains(term)),
                "en" => has_word(label, GENERATED_EN) || label.contains("Control Control"),
                "ja" => has_word(&label.to_ascii_lowercase(), GENERATED_JA),
                _ => false,
            };
            for (found, problem) in [
                (label.trim().chars().count() < 2, "이름이 너무 짧습니다"),
                (
                    description.trim().chars().count() < 12,
                    "설명이 너무 짧습니다",
                ),
                (!is_one_sentence(description), "설명이 한 문장을 넘습니다"),
                (
                    GENERIC_PHRASES
                        .iter()
                        .any(|phrase| description.contains(phrase)),
                    "무엇인지 알려 주지 않는 설명입니다",
                ),
                (
                    language != "ko" && (has_hangul(label) || has_hangul(description)),
                    "한국어가 남아 있습니다",
                ),
                (retired, "쓰지 않기로 한 용어나 변수 이름이 남아 있습니다"),
            ] {
                if found {
                    bad.push(format!("{} {language}: {problem}", copy.key));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn no_description_is_pasted_across_many_fields() {
    let mut uses = BTreeMap::new();
    for copy in FIELD_COPY {
        for (language, _, description) in texts(copy) {
            *uses.entry((language, description)).or_insert(0) += 1;
        }
    }
    uses.retain(|_, count| *count > 3);
    assert!(uses.is_empty(), "{uses:#?}");
}

#[test]
fn the_checks_tell_words_and_hangul_apart() {
    assert!(has_hangul("영문 mixed"));
    assert!(!has_hangul("plain english"));
    assert!(has_word("Cache Secs", GENERATED_EN));
    assert!(!has_word("Seconds of cache", GENERATED_EN));
}
