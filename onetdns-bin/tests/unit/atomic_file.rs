use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::path::PathBuf;

#[test]
/// A change that fails puts back the files changed before it, one created among them included,
/// and leaves the file it failed on as it was.
fn files_changed_together_are_put_back_when_a_later_one_fails() {
    let dir = ScratchDir::new();
    let files = ["kept", "created", "failed"].map(|name| dir.join(name));
    std::fs::write(&files[0], "before").unwrap();
    std::fs::write(&files[2], "before").unwrap();
    let result = change_together(
        &files,
        PathBuf::as_path,
        |path| {
            if *path == files[2] {
                return Err("시험용 실패".to_string());
            }
            atomic_write(path, b"after").map_err(|e| e.to_string())
        },
        holds_after,
    );
    assert_eq!(result.unwrap_err(), "시험용 실패");
    assert_eq!(
        std::fs::read_to_string(&files[0]).unwrap(),
        "before",
        "뒤 파일이 실패했는데 앞서 바꾼 파일을 되돌리지 않았습니다"
    );
    assert!(
        !files[1].exists(),
        "없던 파일을 만든 변경은 그 파일을 지워 되돌려야 합니다"
    );
    assert_eq!(std::fs::read_to_string(&files[2]).unwrap(), "before");
}

/// Whether `path` still holds what the changes in these tests write.
fn holds_after(path: &std::path::Path, _: &()) -> bool {
    std::fs::read(path).is_ok_and(|bytes| bytes == b"after")
}

#[test]
fn a_file_edited_since_its_change_is_not_put_back() {
    let dir = ScratchDir::new();
    let files = ["edited", "failed"].map(|name| dir.join(name));
    for file in &files {
        std::fs::write(file, "before").unwrap();
    }
    let result = change_together(
        &files,
        PathBuf::as_path,
        |path| {
            if *path == files[1] {
                std::fs::write(&files[0], "edited").unwrap();
                return Err("시험용 실패".to_string());
            }
            atomic_write(path, b"after").map_err(|e| e.to_string())
        },
        holds_after,
    );
    assert!(
        result
            .unwrap_err()
            .contains(&files[0].display().to_string()),
        "되돌리지 않은 파일을 오류에 적지 않았습니다"
    );
    assert_eq!(
        std::fs::read_to_string(&files[0]).unwrap(),
        "edited",
        "저장한 뒤 밖에서 고친 파일을 되돌려 그 편집을 지웠습니다"
    );
}
