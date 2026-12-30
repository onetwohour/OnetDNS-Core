use super::*;
use crate::loader::{load_parts, load_parts_with_subscriptions, SubscriptionSource};
use onetdns_core::test_scratch::ScratchDir;

#[test]
/// A half-applied file must not happen.
fn invalid_utf8_file_is_rejected_before_any_rule_is_applied() {
    let dir = ScratchDir::new();
    let path = dir.join("filter-invalid-utf8.list");
    std::fs::write(&path, b"||partial.example^\n\xff\n").unwrap();
    let result = load_parts(
        std::slice::from_ref(&path),
        &[] as &[std::path::PathBuf],
        &[],
        &[],
    );

    assert!(result.is_err());
}

#[test]
fn oversized_rule_line_is_rejected_before_any_rule_is_applied() {
    let dir = ScratchDir::new();
    let path = dir.join("filter-oversized-line.list");
    let mut contents = b"||partial.example^\n".to_vec();
    contents.resize(contents.len() + MAX_LINE_BYTES as usize + 1, b'a');
    std::fs::write(&path, contents).unwrap();
    let result = load_parts(
        std::slice::from_ref(&path),
        &[] as &[std::path::PathBuf],
        &[],
        &[],
    );

    assert!(result.is_err());
}

#[test]
/// Otherwise the filter would silently disappear.
fn configured_filter_files_cannot_fail_open() {
    let dir = ScratchDir::new();
    let missing = dir.join("filter-missing.list");
    let empty = &[] as &[std::path::PathBuf];

    assert!(load_parts(std::slice::from_ref(&missing), empty, &[], &[]).is_err());
    assert!(load_parts(empty, std::slice::from_ref(&missing), &[], &[]).is_err());
    assert!(load_parts_with_subscriptions(
        empty,
        empty,
        &[SubscriptionSource {
            name: "https://lists.example/missing.txt",
            path: &missing,
        }],
        &[],
        &[]
    )
    .is_err());
}
