use super::*;
use crate::test_scratch::ScratchDir;

fn later(path: &Path, secs: u64) -> FileStamp {
    let now = SystemTime::now() + Duration::from_secs(secs);
    FileStamp::taken_at(path, now).unwrap()
}

#[test]
fn an_edit_that_keeps_the_length_and_the_modification_time_shows() {
    let dir = ScratchDir::new();
    let path = dir.join("zone");
    std::fs::write(&path, "one").unwrap();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let before = later(&path, 60);
    assert!(later(&path, 60).unchanged_since(&before));

    // Long enough for the clock the file system stamps changes with to move on.
    std::thread::sleep(Duration::from_millis(50));
    std::fs::write(&path, "two").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    assert!(
        !later(&path, 60).unchanged_since(&before),
        "수정 시각을 되돌린 편집을 알아채지 못했습니다"
    );
}

#[test]
fn a_file_put_in_the_place_of_another_or_of_none_shows() {
    let dir = ScratchDir::new();
    let path = dir.join("zone");
    let absent = FileStamp::of(&path).unwrap();
    assert!(!absent.exists());
    assert!(FileStamp::of(&path).unwrap().unchanged_since(&absent));

    std::fs::write(&path, "one").unwrap();
    let before = later(&path, 60);
    assert!(before.exists() && !before.unchanged_since(&absent));
    let other = dir.join("backup");
    std::fs::write(&other, "two").unwrap();
    std::fs::rename(&other, &path).unwrap();
    assert!(!later(&path, 60).unchanged_since(&before));
    std::fs::remove_file(&path).unwrap();
    assert!(!later(&path, 60).unchanged_since(&before));
}

#[test]
/// Two writes within one tick of the file system's clock carry the same time.
fn a_file_just_written_does_not_count_as_unchanged() {
    let dir = ScratchDir::new();
    let path = dir.join("zone");
    std::fs::write(&path, "one").unwrap();
    let just_written = later(&path, 0);
    assert!(!later(&path, 60).unchanged_since(&just_written));
    assert!(later(&path, 60).unchanged_since(&later(&path, 3)));
}
