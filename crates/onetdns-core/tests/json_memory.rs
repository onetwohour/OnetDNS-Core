//! The heap `json::parse` holds, measured against `json::memory_bound`.

use onetdns_core::json;
use onetdns_core::test_alloc::{self, Counting};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn nested(open: &str, inner: &str, close: &str, depth: usize) -> String {
    format!("{}{inner}{}", open.repeat(depth), close.repeat(depth))
}

/// One past a power of two: a container with this many items has just doubled its slots, and held
/// the old ones too while it moved them.
const ITEMS: usize = (1 << 14) + 1;

#[test]
/// The texts that make `parse` hold the most per byte: one slot after another, containers with one
/// item, nesting, many keys, and strings of every kind, finished or cut off.
fn parse_holds_no_more_than_its_memory_bound() {
    let keys = (0..ITEMS)
        .map(|key| format!("\"{key}\":{key}"))
        .collect::<Vec<_>>()
        .join(",");
    let items = |item: &str| format!("[{}]", vec![item; ITEMS].join(","));
    let cases = [
        ("값만 이어진 배열", items("0")),
        ("원소 하나인 배열", items("[0]")),
        ("빈 배열", items("[]")),
        (
            "깊은 배열",
            format!("[{}]", vec![nested("[", "0", "]", 100); 300].join(",")),
        ),
        ("항목 하나인 객체", items("{\"\":0}")),
        (
            "깊은 객체",
            format!("[{}]", vec![nested("{\"\":", "0", "}", 100); 200].join(",")),
        ),
        ("키가 많은 객체", format!("{{{keys}}}")),
        ("짧은 문자열", items("\"a\"")),
        ("긴 문자열", format!("\"{}\"", "x".repeat(100_000))),
        // Long runs make the string about as long as its text, and the escapes between them make it
        // grow a push at a time: the last run finds it full and doubles it.
        (
            "구간 사이의 이스케이프",
            format!("\"{}\"", format!("{}\\n", "x".repeat(1023)).repeat(64)),
        ),
        ("넓은 문자", format!("\"{}\"", "한".repeat(30_000))),
        (
            "이스케이프",
            format!("\"{}\"", "\\u00e9\\n\\ud83d\\ude00".repeat(5_000)),
        ),
        (
            "설정 변경",
            format!(
                "{{\"block_rules\":[{}],\
                 \"upstream\":{{\"servers\":[\"1.1.1.1\"],\"timeout_ms\":800}}}}",
                vec!["\"||ads.example.com^\""; 5_000].join(",")
            ),
        ),
        ("끝나지 않은 배열", format!("[{}", "0,".repeat(ITEMS))),
        ("끝나지 않은 문자열", format!("[\"{}", "x".repeat(50_000))),
        ("중복 키", format!("{{{keys},\"0\":0}}")),
        ("값이 아닌 입력", "x".to_string()),
        ("빈 입력", String::new()),
    ];
    for (name, text) in cases {
        let peak = test_alloc::peak(|| json::parse(&text));
        let bound = json::memory_bound(&text);
        assert!(
            peak <= bound,
            "{name}: 파싱이 {peak}바이트를 쥐었는데 상한은 {bound}바이트입니다"
        );
    }
}
