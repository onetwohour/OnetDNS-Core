//! The heap `json::parse` holds, measured against `json::memory_bound`. The allocator counts every
//! allocation in this binary, so it holds only this test.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::json;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn hold(bytes: usize) {
    let held = HELD.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(held, Ordering::Relaxed);
}

/// Counts what is held and the most held at once. A realloc may move the block, holding the old one
/// and the new one together for a moment, so it counts both.
struct Counting;

// SAFETY: only counts; every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, passed on.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            hold(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, passed on.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            hold(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's block and layout, passed on.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's block, layout and size, passed on.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            hold(new_size);
            HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most `parse` held at once for `text`, its result included.
fn peak_while_parsing(text: &str) -> usize {
    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let parsed = json::parse(text);
    let peak = PEAK.load(Ordering::Relaxed) - before;
    drop(parsed);
    peak
}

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
        let peak = peak_while_parsing(&text);
        let bound = json::memory_bound(&text);
        assert!(
            peak <= bound,
            "{name}: 파싱이 {peak}바이트를 쥐었는데 상한은 {bound}바이트입니다"
        );
    }
}
