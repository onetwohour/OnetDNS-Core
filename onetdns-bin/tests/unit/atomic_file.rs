use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::io::Write as _;
use std::path::{Path, PathBuf};

fn stage_after(path: &impl AsRef<Path>) -> Result<(Staged, ()), ChangeError> {
    let path = path.as_ref();
    Staged::write(path, false, |file| file.write_all(b"after"))
        .map_err(|error| failed_at(path, &error))
}

fn refusal() -> ChangeError {
    ChangeError::Refused("시험용 실패".into())
}

fn holds_after(path: &Path, _: &()) -> bool {
    std::fs::read(path).is_ok_and(|bytes| bytes == b"after")
}

fn files_holding_before(dir: &ScratchDir) -> [PathBuf; 3] {
    let files = ["one", "two", "three"].map(|name| dir.join(name));
    for file in &files {
        std::fs::write(file, "before").unwrap();
    }
    files
}

fn contents(files: &[PathBuf]) -> Vec<String> {
    let read = |file: &PathBuf| std::fs::read_to_string(file).unwrap();
    files.iter().map(read).collect()
}

fn names_in(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[test]
fn files_changed_together_all_hold_what_was_written() {
    let dir = ScratchDir::new();
    let files = files_holding_before(&dir);
    change_together(&files, stage_after, |_| Ok(()), holds_after).unwrap();
    assert_eq!(contents(&files), ["after"; 3]);
    assert_eq!(names_in(&dir), 3, "임시 파일이 남았습니다");
}

#[test]
fn no_file_is_replaced_before_every_new_one_is_written() {
    let dir = ScratchDir::new();
    let files = files_holding_before(&dir);
    let result = change_together(
        &files,
        |path| {
            if *path == files[2] {
                assert_eq!(contents(&files), ["before"; 3]);
                return Err(refusal());
            }
            stage_after(path)
        },
        |_| panic!("아직 쓰지 못한 파일이 있는데 바꾸려 했습니다"),
        holds_after,
    );
    assert!(
        matches!(result, Err(ChangeError::Refused(reason)) if reason == refusal().to_string()),
        "아무것도 바꾸지 않은 거절은 그대로 알려야 합니다"
    );
    assert_eq!(contents(&files), ["before"; 3]);
    assert_eq!(names_in(&dir), 3, "임시 파일이 남았습니다");
}

#[test]
fn files_changed_together_are_put_back_when_a_later_one_fails() {
    let dir = ScratchDir::new();
    let files = files_holding_before(&dir);
    let result = change_together(
        &files,
        stage_after,
        |path| {
            if *path == files[2] {
                assert_eq!(contents(&files), ["after", "after", "before"]);
                return Err(refusal());
            }
            Ok(())
        },
        holds_after,
    );
    let error = result.unwrap_err().to_string();
    assert!(error.contains("시험용 실패"), "{error}");
    assert_eq!(
        contents(&files),
        ["before"; 3],
        "뒤 파일이 실패했는데 앞서 바꾼 파일을 되돌리지 않았습니다"
    );
    assert_eq!(names_in(&dir), 3, "임시 파일이 남았습니다");
}

#[test]
fn a_file_edited_since_its_change_is_not_put_back() {
    let dir = ScratchDir::new();
    let files = files_holding_before(&dir);
    let result = change_together(
        &files,
        stage_after,
        |path| {
            if *path == files[2] {
                std::fs::write(&files[0], "edited").unwrap();
                return Err(refusal());
            }
            Ok(())
        },
        holds_after,
    );
    let error = result.unwrap_err().to_string();
    assert!(
        error.contains(&files[0].display().to_string()),
        "되돌리지 않은 파일을 오류에 적지 않았습니다: {error}"
    );
    assert_eq!(
        contents(&files),
        ["edited", "before", "before"],
        "저장한 뒤 밖에서 고친 파일을 되돌려 그 편집을 지웠습니다"
    );
}

#[cfg(unix)]
#[test]
fn files_whose_folder_cannot_be_flushed_are_put_back() {
    let dir = ScratchDir::new();
    let files = files_holding_before(&dir);
    onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
    let result = change_together(&files, stage_after, |_| Ok(()), holds_after);
    onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(false));
    assert!(result.is_err());
    assert_eq!(contents(&files), ["before"; 3]);
}

#[test]
fn a_file_that_did_not_exist_is_gone_again_when_a_later_one_fails() {
    let dir = ScratchDir::new();
    let files = ["new", "later"].map(|name| dir.join(name));
    let result = change_together(
        &files,
        stage_after,
        |path| {
            if *path == files[1] {
                Err(refusal())
            } else {
                Ok(())
            }
        },
        holds_after,
    );
    assert!(result.is_err());
    assert_eq!(names_in(&dir), 0, "없던 파일이나 임시 파일이 남았습니다");
    change_together(&files, stage_after, |_| Ok(()), holds_after).unwrap();
    assert_eq!(contents(&files), ["after"; 2]);
    assert_eq!(names_in(&dir), 2, "임시 파일이 남았습니다");
}
