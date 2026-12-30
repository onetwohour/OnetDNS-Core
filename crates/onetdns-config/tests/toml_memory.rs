//! The heap `toml::parse` and `toml::top_entries` hold, measured against `toml::memory_bound`.

use std::alloc::System;

use onetdns_config::toml;
use onetdns_core::test_alloc::{self, Counting};

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

/// One past a power of two: a list with this many items has just doubled its slots, and held the
/// old ones too while it moved them.
const ITEMS: usize = (1 << 14) + 1;

/// The deepest nesting the parser takes.
const DEPTH: usize = 64;

fn lines(count: usize, line: impl Fn(usize) -> String) -> String {
    (0..count).map(line).collect()
}

fn list(item: &str, count: usize) -> String {
    format!("a = [{}]\n", vec![item; count].join(","))
}

fn nested(open: &str, inner: &str, close: &str, depth: usize) -> String {
    format!("{}{inner}{}", open.repeat(depth), close.repeat(depth))
}

/// One past a power of two long, so its buffer has just doubled.
fn long(i: usize) -> String {
    format!("{i:05}{}", "x".repeat(1020))
}

/// Keys in the order that leaves std's `BTreeMap` least full: each full leaf splits at its middle,
/// and the half left with five entries is never written again.
fn worst_order(count: usize) -> Vec<String> {
    let top = 10 * count;
    let mut keys = vec![top - 10, top - 8, top - 6, top - 4, top - 2, top - 1];
    let mut least = top - 10;
    while keys.len() < count {
        keys.extend((1..=5).map(|step| least - 2 * step));
        keys.push(least - 1);
        least -= 10;
    }
    keys.truncate(count);
    keys.iter().map(|key| format!("k{key:08}")).collect()
}

fn config() -> String {
    let rules = vec!["\"||ads.example.com^\""; 5_000].join(", ");
    let records = lines(2_000, |i| {
        format!("  \"host{i} 300 IN A 192.0.2.{}\",\n", i % 256)
    });
    format!(
        "# 설정 [예시] = \"주석\" {{ ' \n\
         listen = [\"0.0.0.0:53\", \"[::]:53\"]  # 주석 안의 [ {{ \" '\n\
         upstream = \"https://dns.example/dns-query\"\n\
         cache_size = 4_096\nrate = 1.5e3\nenabled = true\n\n\
         [filter]\nblock_rules = [{rules}]\n\
         lists = [\n  {{ url = \"https://lists.example/a.txt\", enabled = true }},\n\
         \x20 {{ url = 'https://lists.example/b.txt', enabled = false }},\n]\n\n\
         [[zone]]\nname = 'example.test'\nrecords = [\n{records}]\n"
    )
}

fn keys(i: usize) -> String {
    format!("k{i} = {i}\n")
}

/// Lists of one slot after another, tables and lists with one item, nesting, and many keys and
/// headers in the order that fills tables least.
fn structures() -> Vec<(&'static str, String)> {
    let worst = worst_order(ITEMS);
    vec![
        ("값만 이어진 배열", list("0", ITEMS)),
        ("원소 하나인 배열", list("[0]", ITEMS)),
        ("빈 배열", list("[]", ITEMS)),
        ("깊은 배열", list(&nested("[", "0", "]", DEPTH - 1), 300)),
        ("항목 하나인 인라인 표", list("{b = 0}", ITEMS)),
        ("빈 인라인 표", list("{}", ITEMS)),
        (
            "깊은 인라인 표",
            list(&nested("{b = ", "0", "}", DEPTH - 1), 200),
        ),
        ("키가 많은 파일", lines(ITEMS, keys)),
        ("키가 많은 표", format!("[t]\n{}", lines(ITEMS, keys))),
        (
            "헤더가 많은 파일",
            lines(ITEMS, |i| format!("[t{i}]\nk = {i}\n")),
        ),
        ("표 배열", lines(ITEMS, |i| format!("[[t]]\nk = {i}\n"))),
        (
            "잎을 가장 덜 채우는 순서의 키",
            lines(ITEMS, |i| format!("{} = 0\n", worst[i])),
        ),
        (
            "잎을 가장 덜 채우는 순서의 인라인 표",
            format!("a = {{{}}}\n", worst.join(" = 0, ") + " = 0"),
        ),
    ]
}

/// Strings of every kind, as values, keys and header names.
fn texts() -> Vec<(&'static str, String)> {
    vec![
        ("짧은 문자열", list("\"a\"", ITEMS)),
        ("리터럴 문자열", list("'a\\b'", ITEMS)),
        ("긴 문자열", format!("a = \"{}\"\n", "x".repeat(100_000))),
        // Long runs make the string about as long as its text, and the escapes between them make it
        // grow a push at a time: the last run finds it full and doubles it.
        (
            "구간 사이의 이스케이프",
            format!(
                "a = \"{}\"\n",
                format!("{}\\n", "x".repeat(1023)).repeat(64)
            ),
        ),
        ("넓은 문자", format!("a = \"{}\"\n", "한".repeat(30_000))),
        (
            "유니코드 이스케이프",
            format!("a = \"{}\"\n", "\\u00e9\\U0001F600\\n".repeat(5_000)),
        ),
        (
            "따옴표 키",
            lines(300, |i| format!("\"{}\" = 0\n", long(i))),
        ),
        (
            "따옴표 표 이름",
            lines(300, |i| format!("[\"{}\"]\nk = 0\n", long(i))),
        ),
        ("설정 파일", config()),
        ("BOM", "\u{feff}a = 1\n".to_string()),
        ("빈 입력", String::new()),
    ]
}

/// Texts refused after the parser holds the most it can, and errors that quote the longest tokens.
fn errors() -> Vec<(&'static str, String)> {
    vec![
        (
            "깊이를 넘은 중첩",
            format!("a = {}\n", nested("[", "0", "]", DEPTH + 1)),
        ),
        ("끝나지 않은 배열", format!("a = [{}", "0,".repeat(ITEMS))),
        (
            "끝나지 않은 문자열",
            format!("a = \"{}", "x".repeat(50_000)),
        ),
        ("끝나지 않은 키", format!("\"{}", "x".repeat(50_000))),
        ("중복 키", format!("{}k0 = 0\n", lines(ITEMS, keys))),
        (
            "표 안의 중복 키",
            format!(
                "[\"{0}\"]\n\"{1}\" = 0\n\"{1}\" = 1\n",
                "t".repeat(8_193),
                "k".repeat(8_193)
            ),
        ),
        ("너무 큰 정수", format!("a = {}\n", "9".repeat(10_000))),
        ("알 수 없는 값", format!("a = {}\n", "\u{1f}".repeat(100))),
        (
            "문자 중간에서 끊긴 값",
            format!("a = {}{}\n", "\u{1f}".repeat(39), "한".repeat(10)),
        ),
    ]
}

#[test]
/// The texts that make the parser hold the most per byte, accepted or refused.
fn parsing_holds_no_more_than_its_memory_bound() {
    let accepted = structures()
        .into_iter()
        .chain(texts())
        .map(|case| (case, true));
    let refused = errors().into_iter().map(|case| (case, false));
    for ((name, text), valid) in accepted.chain(refused) {
        assert_eq!(
            toml::parse(&text).is_ok(),
            valid,
            "{name}: parse 결과가 다릅니다"
        );
        assert_eq!(
            toml::top_entries(&text).is_ok(),
            valid,
            "{name}: top_entries 결과가 다릅니다"
        );
        let bound = toml::memory_bound(&text);
        let parsed = test_alloc::peak(|| toml::parse(&text));
        let entries = test_alloc::peak(|| toml::top_entries(&text));
        assert!(
            parsed <= bound,
            "{name}: parse 가 {parsed}바이트를 쥐었는데 상한은 {bound}바이트입니다"
        );
        assert!(
            entries <= bound,
            "{name}: top_entries 가 {entries}바이트를 쥐었는데 상한은 {bound}바이트입니다"
        );
    }
}
