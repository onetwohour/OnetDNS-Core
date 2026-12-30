//! The heap `json::parse` holds, measured against `json::memory_bound`.

use std::alloc::System;

use onetdns_core::json::{self, Json};
use onetdns_core::test_alloc::{self, Counting};

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

fn nested(open: &str, inner: &str, close: &str, depth: usize) -> String {
    format!("{}{inner}{}", open.repeat(depth), close.repeat(depth))
}

/// One past a power of two: a container that grew a slot at a time would have just doubled its
/// slots at this many items, and held the old ones too while it moved them.
const ITEMS: usize = (1 << 14) + 1;

fn items(item: &str) -> String {
    format!("[{}]", vec![item; ITEMS].join(","))
}

fn keys() -> String {
    (0..ITEMS)
        .map(|key| format!("\"{key}\":{key}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The deepest nesting the parser takes.
fn deepest() -> usize {
    (1..)
        .find(|&depth| json::parse(&nested("[", "0", "]", depth + 1)).is_err())
        .unwrap_or(0)
}

/// Containers of one slot after another, of one item each, nested as deep as the parser takes,
/// and wide.
fn containers() -> Vec<(&'static str, String)> {
    let inner = deepest() - 1;
    vec![
        ("값만 이어진 배열", items("0")),
        ("원소 하나인 배열", items("[0]")),
        ("빈 배열", items("[]")),
        (
            "깊은 배열",
            format!("[{}]", vec![nested("[", "0", "]", inner); 300].join(",")),
        ),
        ("항목 하나인 객체", items("{\"\":0}")),
        (
            "깊은 객체",
            format!(
                "[{}]",
                vec![nested("{\"\":", "0", "}", inner); 200].join(",")
            ),
        ),
        ("키가 많은 객체", format!("{{{}}}", keys())),
        (
            "안쪽이 더 넓은 객체",
            format!("{{\"a\":{{{}}},\"b\":0}}", keys()),
        ),
        (
            "설정 변경",
            format!(
                "{{\"block_rules\":[{}],\
                 \"upstream\":{{\"servers\":[\"1.1.1.1\"],\"timeout_ms\":800}}}}",
                vec!["\"||ads.example.com^\""; 5_000].join(",")
            ),
        ),
    ]
}

/// Strings of every kind, and brackets the scan must not take for containers.
fn strings() -> Vec<(&'static str, String)> {
    vec![
        ("짧은 문자열", items("\"a\"")),
        ("문자열 속 괄호", items("\"[{,\\\"]}\"")),
        ("긴 문자열", format!("\"{}\"", "x".repeat(100_000))),
        // A string that grew as it was read would be about as long as its text after the long
        // runs, and the escapes between them would make it grow a push at a time: the last run
        // would find it full and double it.
        (
            "구간 사이의 이스케이프",
            format!("\"{}\"", format!("{}\\n", "x".repeat(1023)).repeat(64)),
        ),
        ("넓은 문자", format!("\"{}\"", "한".repeat(30_000))),
        (
            "이스케이프",
            format!("\"{}\"", "\\u00e9\\n\\ud83d\\ude00".repeat(5_000)),
        ),
    ]
}

/// Texts refused after the parse holds the most it can.
fn errors() -> Vec<(&'static str, String)> {
    vec![
        ("끝나지 않은 배열", format!("[{}", "0,".repeat(ITEMS))),
        ("끝에 쉼표가 붙은 배열", format!("[{}]", "0,".repeat(ITEMS))),
        ("끝나지 않은 객체", format!("{{{}", keys())),
        ("끝나지 않은 문자열", format!("[\"{}", "x".repeat(50_000))),
        (
            "백슬래시로 끝난 문자열",
            format!("[\"{}\\", "x".repeat(50_000)),
        ),
        ("중복 키", format!("{{{},\"0\":0}}", keys())),
        (
            "깊이를 넘은 중첩",
            format!("[{}{}]", "0,".repeat(ITEMS), nested("[", "0", "]", 200)),
        ),
        ("뒤에 남은 값", format!("0 {}", items("[0]"))),
        ("값이 아닌 입력", "x".to_string()),
        ("빈 입력", String::new()),
    ]
}

/// Whether every container in `value` holds exactly its items.
fn full(value: &Json) -> bool {
    match value {
        Json::Arr(items) => items.capacity() == items.len() && items.iter().all(full),
        Json::Obj(entries) => {
            entries.capacity() == entries.len() && entries.iter().all(|(_, value)| full(value))
        }
        _ => true,
    }
}

#[test]
/// The parse allocates every container and string at its final size: for valid text each
/// container holds exactly its items, and the bound is what the parse held plus the room the
/// bound of empty text leaves for an error message. For refused text the parse holds at most the
/// bound.
fn parse_holds_what_its_memory_bound_counts() {
    let error = json::memory_bound("");
    let accepted = containers()
        .into_iter()
        .chain(strings())
        .map(|case| (case, true));
    let refused = errors().into_iter().map(|case| (case, false));
    for ((name, text), valid) in accepted.chain(refused) {
        let parsed = json::parse(&text);
        assert_eq!(parsed.is_ok(), valid, "{name}: 파싱 결과가 다릅니다");
        if let Ok(value) = &parsed {
            assert!(full(value), "{name}: 항목보다 큰 컨테이너가 있습니다");
        }
        drop(parsed);
        let peak = test_alloc::peak(|| json::parse(&text));
        let bound = json::memory_bound(&text);
        if valid {
            assert_eq!(
                bound,
                peak + error,
                "{name}: 파싱이 {peak}바이트를 쥐었는데 상한은 {bound}바이트입니다"
            );
        } else {
            assert!(
                peak <= bound,
                "{name}: 파싱이 {peak}바이트를 쥐었는데 상한은 {bound}바이트입니다"
            );
        }
    }
}
