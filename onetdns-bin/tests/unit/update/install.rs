use super::*;
use crate::update::testing::install_in;
use onetdns_core::test_scratch::ScratchDir;
use sha2::{Digest, Sha256};

#[test]
/// On Windows, only the executable siblings end in .exe.
fn sibling_names_follow_the_contract() {
    let dir = PathBuf::from("dir");
    let names = |name: &str, windows: bool| {
        let (stem, extension) = split_name(OsStr::new(name), windows);
        let install = Install {
            path: dir.join(name),
            dir: dir.clone(),
            stem,
            extension,
        };
        [
            install.staged(),
            install.previous(),
            install.failed(),
            install.retired(),
            install.record_path(),
            install.lock_path(),
        ]
        .map(|path| {
            path.file_name()
                .expect("이름")
                .to_string_lossy()
                .into_owned()
        })
    };
    assert_eq!(
        names("OnetDNS", false),
        [
            "OnetDNS.new",
            "OnetDNS.previous",
            "OnetDNS.failed",
            "OnetDNS.retired",
            "OnetDNS.update",
            "OnetDNS.update.lock"
        ]
    );
    assert_eq!(
        names("OnetDNS.exe", true),
        [
            "OnetDNS.new.exe",
            "OnetDNS.previous.exe",
            "OnetDNS.failed.exe",
            "OnetDNS.retired.exe",
            "OnetDNS.update",
            "OnetDNS.update.lock"
        ]
    );
    assert_eq!(names("OnetDNS.EXE", true)[0], "OnetDNS.new.EXE");
    assert_eq!(names("onetdns", true)[0], "onetdns.new");
}

#[test]
fn deleted_executable_paths_are_refused() {
    let deleted = Install::at(PathBuf::from("/usr/local/bin/OnetDNS (deleted)"));
    assert_eq!(deleted.is_err(), cfg!(target_os = "linux"));
    assert!(Install::at(PathBuf::from("OnetDNS")).is_err());
}

#[cfg(windows)]
#[test]
fn rename_waits_while_another_handle_refuses_sharing() {
    use std::os::windows::fs::OpenOptionsExt;

    let scratch = ScratchDir::new();
    let (from, to) = (
        scratch.join("OnetDNS.exe"),
        scratch.join("OnetDNS.failed.exe"),
    );
    std::fs::write(&from, b"image").expect("파일 쓰기");
    let held = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&from)
        .expect("공유 없이 열기");
    assert_eq!(
        std::fs::rename(&from, &to)
            .err()
            .and_then(|error| error.raw_os_error()),
        Some(ERROR_SHARING_VIOLATION),
        "공유 없이 연 파일의 이름이 바뀌어 재시도를 확인할 수 없습니다"
    );

    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(held);
    });
    rename(&from, &to).expect("핸들이 닫힌 뒤의 이름 바꾸기");
    release.join().expect("핸들을 닫는 스레드");
    assert!(!from.exists() && to.exists());
}

#[test]
fn lock_is_exclusive_and_released_on_drop() {
    let scratch = ScratchDir::new();
    let install = install_in(&scratch);
    let held = install.lock(Duration::ZERO).expect("첫 잠금");
    assert!(matches!(
        install.lock(Duration::from_millis(120)),
        Err(LockError::Busy)
    ));
    drop(held);
    install.lock(Duration::ZERO).expect("놓은 뒤의 잠금");
}

#[test]
/// Both read as empty, handled as a stale record.
fn oversized_or_binary_records_read_as_empty() {
    let scratch = ScratchDir::new();
    let install = install_in(&scratch);
    assert_eq!(install.read_record().expect("없는 기록"), None);
    std::fs::write(install.record_path(), vec![b'a'; 5000]).expect("큰 기록");
    assert_eq!(install.read_record().expect("큰 기록"), Some(String::new()));
    std::fs::write(install.record_path(), [0xff, 0xfe]).expect("깨진 기록");
    assert_eq!(
        install.read_record().expect("깨진 기록"),
        Some(String::new())
    );
}

#[test]
/// No tail of the old record is left.
fn overwrite_replaces_the_whole_record() {
    let scratch = ScratchDir::new();
    let path = scratch.join("record");
    std::fs::write(&path, "state=trial\nlonger tail that must vanish\n").expect("기록");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("핸들");
    overwrite(&mut file, "state=committed\n").expect("덮어쓰기");
    drop(file);
    assert_eq!(
        std::fs::read_to_string(&path).expect("다시 읽기"),
        "state=committed\n"
    );
}

fn stage(install: &Install, lock: &UpdateLock, executable: &[u8]) -> Result<(), String> {
    install.stage(lock, executable, &Sha256::digest(executable).into())
}

#[test]
fn a_staged_executable_must_match_the_manifest() {
    let scratch = ScratchDir::new();
    let install = install_in(&scratch);
    std::fs::write(install.path(), b"old").expect("이전 파일");
    let lock = install.lock(Duration::ZERO).expect("잠금");
    let expected = Sha256::digest(b"new").into();
    for received in [b"nEw".as_slice(), b"ne", b"new!"] {
        assert!(install.stage(&lock, received, &expected).is_err());
        assert!(
            !install.staged().exists(),
            "확인하지 못한 파일을 남겼습니다"
        );
    }
    install.stage(&lock, &b"new"[..], &expected).expect(".new");
}

/// A process actually running from the install path. The swap only means something against a
/// running image: Windows cannot delete a running file, and Unix cannot write one.
struct Running(std::process::Child);

impl Running {
    /// If it exited, the swap did not touch a running file.
    fn assert_alive(&mut self) {
        assert!(
            self.0.try_wait().expect("자식 프로세스 상태").is_none(),
            "설치 경로에서 실행한 자식 프로세스가 이미 끝났습니다"
        );
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Copies this test binary to the install path and runs, as a child, a test that only waits.
fn run_copy_of_this_binary(install: &Install) -> Running {
    std::fs::copy(
        std::env::current_exe().expect("테스트 바이너리"),
        install.path(),
    )
    .expect("설치 경로에 복사");
    let mut command = std::process::Command::new(install.path());
    command
        .args([
            "--ignored",
            "--exact",
            "update::install::tests::waits_while_a_test_swaps_its_executable",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // Linux refuses to exec while a child another test thread spawned holds an inherited write
    // handle to the fresh copy, so this uses the retry the update uses to start a new
    // executable.
    let child = crate::update::apply::spawn(&mut command).expect("설치 경로의 실행");
    std::thread::sleep(Duration::from_millis(300));
    Running(child)
}

#[test]
#[ignore = "맞바꾸기 테스트가 자식 프로세스로 실행한다"]
/// Does not end until the parent test closes stdin. A fixed sleep could end first where the
/// parent takes longer, hashing a large test binary several times. The OS closes the pipe if
/// the parent dies, so nothing is left behind.
fn waits_while_a_test_swaps_its_executable() {
    let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
}

#[test]
/// After the swap, the install path holds the new file and .previous the old one; after the
/// revert, the install path holds the old file again. A changed .previous is not restored.
fn running_executable_swaps_and_reverts() {
    let scratch = ScratchDir::new();
    let install = install_in(&scratch);
    let mut running = run_copy_of_this_binary(&install);
    running.assert_alive();
    let old = sha256_file(install.path()).expect("이전 해시");

    let lock = install.lock(Duration::ZERO).expect("잠금");
    let new_bytes = b"new executable bytes".to_vec();
    stage(&install, &lock, &new_bytes).expect(".new 쓰기");
    install.swap(&lock).expect("맞바꾸기");
    assert_eq!(std::fs::read(install.path()).expect("설치 경로"), new_bytes);
    assert_eq!(sha256_file(&install.previous()).expect(".previous"), old);
    assert!(!install.staged().exists());

    assert!(
        install.restore_previous(&lock, &[0u8; 32]).is_err(),
        "다른 해시를 주면 되돌리지 않아야 합니다"
    );
    assert_eq!(std::fs::read(install.path()).expect("설치 경로"), new_bytes);

    install.restore_previous(&lock, &old).expect("되돌리기");
    assert_eq!(sha256_file(install.path()).expect("되돌린 설치 경로"), old);
    assert!(!install.previous().exists());
    running.assert_alive();
}

#[test]
/// A Windows supervisor stays the version it started as, so its image is .previous after one
/// update and still running at the next. That swap moves it aside, and a start after it ended
/// removes it. Unix deletes a running file, so it moves nothing.
fn a_running_previous_does_not_stop_the_next_swap() {
    let scratch = ScratchDir::new();
    let install = install_in(&scratch);
    let mut running = run_copy_of_this_binary(&install);
    let image = sha256_file(install.path()).expect("실행 중인 이미지");
    let lock = install.lock(Duration::ZERO).expect("잠금");
    for update in [b"second".as_slice(), b"third".as_slice()] {
        stage(&install, &lock, update).expect(".new 쓰기");
        install.swap(&lock).expect("맞바꾸기");
        assert_eq!(std::fs::read(install.path()).expect("설치 경로"), update);
    }
    assert_eq!(
        std::fs::read(install.previous()).expect(".previous"),
        b"second"
    );
    running.assert_alive();
    if cfg!(unix) {
        assert!(!install.retired().exists());
        return;
    }
    assert_eq!(sha256_file(&install.retired()).expect(".retired"), image);
    assert!(install.has_update_files());

    install.remove_leftovers(&lock);
    assert!(
        install.retired().exists(),
        "실행 중인 파일은 지울 수 없습니다"
    );
    drop(running);
    install.remove_leftovers(&lock);
    assert!(!install.retired().exists());
}

#[test]
fn the_previous_version_stays_in_place_while_a_rollback_is_staged() {
    let scratch = ScratchDir::new();
    let install = install_in(&scratch);
    std::fs::write(install.previous(), b"previous").expect(".previous");
    let lock = install.lock(Duration::ZERO).expect("잠금");
    install.stage_previous(&lock).expect(".new");
    assert_eq!(std::fs::read(install.staged()).expect(".new"), b"previous");
    // What the next start does after a stop during the preflight.
    install.remove_leftovers(&lock);
    assert_eq!(
        std::fs::read(install.previous()).expect(".previous"),
        b"previous"
    );

    install.stage_previous(&lock).expect(".new");
    std::fs::remove_file(install.previous()).expect("맞바꾸기가 지운 .previous");
    install.unstage_previous(&lock);
    assert_eq!(
        std::fs::read(install.previous()).expect(".previous"),
        b"previous"
    );
    assert!(!install.staged().exists());
}

#[cfg(unix)]
#[test]
fn staged_file_keeps_mode_and_refuses_setuid() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = ScratchDir::new();
    let install = install_in(&scratch);
    std::fs::write(install.path(), b"old").expect("이전 파일");
    std::fs::set_permissions(install.path(), std::fs::Permissions::from_mode(0o750)).expect("권한");
    let lock = install.lock(Duration::ZERO).expect("잠금");
    stage(&install, &lock, b"new").expect(".new");
    let mode = std::fs::metadata(install.staged())
        .expect(".new")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o750);

    std::fs::set_permissions(install.path(), std::fs::Permissions::from_mode(0o4755))
        .expect("setuid");
    assert!(stage(&install, &lock, b"new").is_err());
}
