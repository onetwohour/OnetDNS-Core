use super::*;

use std::sync::{Arc, Mutex};

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::MutexExt;

use crate::config::ConfigTextSlot;

#[cfg(unix)]
#[test]
fn a_save_that_fails_after_the_rename_puts_the_previous_file_back() {
    let dir = ScratchDir::new();
    let file_path = dir.join("edit-directory-sync.toml");
    std::fs::write(&file_path, "cache_size = 4096\n").unwrap();
    let path = Some(file_path.clone());
    let prev: ConfigTextSlot = Arc::new(Mutex::new(None));
    let reload = Signal::default();

    onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
    let result = apply_config_edit(&path, &prev, &reload, |_| {
        Ok("cache_size = 8192\n".to_string())
    });
    onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(false));

    let on_disk = std::fs::read_to_string(&file_path).unwrap();
    assert!(result.is_err());
    assert!(prev.lock_recover().is_none());
    assert!(!reload.is_raised());
    assert_eq!(
        on_disk, "cache_size = 4096\n",
        "실패를 알렸으면 다음 시작에 새 설정이 적용되면 안 됩니다"
    );
}

#[test]
fn failed_config_edit_leaves_file_snapshot_and_reload_untouched() {
    let dir = ScratchDir::new();
    let file_path = dir.join("edit-noop.toml");
    std::fs::write(&file_path, "cache_size = 4096\n").unwrap();
    let path = Some(file_path.clone());
    let prev: ConfigTextSlot = Arc::new(Mutex::new(None));
    let reload = Signal::default();

    let result = apply_config_edit(&path, &prev, &reload, |_| {
        Err("일치하는 항목이 없습니다".to_string())
    });

    assert!(result.is_err());
    assert!(prev.lock_recover().is_none());
    assert!(!reload.is_raised());
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "cache_size = 4096\n"
    );
}
