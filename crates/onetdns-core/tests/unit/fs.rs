use super::*;
use crate::test_scratch::ScratchDir;

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn temporaries_of(path: &Path) -> usize {
    let prefix = format!(
        ".{}.tmp.",
        path.file_name().and_then(|name| name.to_str()).unwrap()
    );
    std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .count()
}

#[test]
fn a_failed_streaming_write_keeps_the_previous_file_and_no_temporary() {
    let dir = ScratchDir::new();
    let path = dir.join("stream");
    atomic_write(&path, b"previous").unwrap();
    let result = atomic_write_with(&path, false, |file| {
        file.write_all(b"partial")?;
        Err::<(), _>(io::Error::other("injected streaming failure"))
    });
    assert!(result.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"previous");
    assert_eq!(
        temporaries_of(&path),
        0,
        "실패한 스트리밍 임시 파일이 남으면 안 됩니다"
    );
}

#[test]
fn a_failed_replace_reports_failure_and_leaves_no_temporary() {
    let target = ScratchDir::new();

    atomic_write(&target, b"data").unwrap_err();
    assert!(target.is_dir());
    let leftovers = temporaries_of(&target);
    assert_eq!(leftovers, 0, "교체에 실패한 임시 파일이 남으면 안 됩니다");
}

#[test]
fn a_staged_file_changes_nothing_until_it_is_put() {
    let dir = ScratchDir::new();
    let path = dir.join("staged");
    std::fs::write(&path, b"before").unwrap();
    let stage = |text: &[u8]| Staged::write(&path, false, |file| file.write_all(text)).unwrap();
    let held = |expected: &[u8], temporaries| {
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        assert_eq!(temporaries_of(&path), temporaries);
    };
    let (staged, ()) = stage(b"after");
    staged.flush().unwrap();
    held(b"before", 1);
    drop(staged);
    held(b"before", 0);
    let previous = stage(b"after").0.swap().unwrap();
    held(b"after", 1);
    previous.put().unwrap();
    held(b"before", 0);
    drop(stage(b"after").0.swap().unwrap());
    held(b"after", 0);
}

#[test]
fn what_a_new_file_replaced_is_no_file() {
    let dir = ScratchDir::new();
    let path = dir.join("new");
    let (staged, ()) = Staged::write(&path, false, |file| file.write_all(b"text")).unwrap();
    let previous = staged.swap().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"text");
    previous.put().unwrap();
    assert!(!path.try_exists().unwrap());

    let (staged, ()) = Staged::write(&path, false, |file| file.write_all(b"text")).unwrap();
    let previous = staged.swap().unwrap();
    std::fs::remove_file(&path).unwrap();
    previous.put().unwrap();
    assert!(!path.try_exists().unwrap());
}

#[test]
fn checking_a_replacement_writes_nothing() {
    let dir = ScratchDir::new();
    let path = dir.join("kept");
    std::fs::write(&path, b"previous").unwrap();
    check_replaceable(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"previous");
    assert_eq!(temporaries_of(&path), 0, "확인용 임시 파일이 남았습니다");
    check_replaceable(&dir.join("missing")).unwrap();
    assert!(!dir.join("missing").try_exists().unwrap());
    assert!(
        check_replaceable(&dir).is_err(),
        "폴더를 바꿀 수 있다고 했습니다"
    );
}

#[cfg(unix)]
#[test]
fn a_failed_directory_flush_names_the_folder_and_leaves_the_new_file() {
    let dir = ScratchDir::new();
    let path = dir.join("directory-sync");
    atomic_write(&path, b"previous").unwrap();
    FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
    let result = atomic_write(&path, b"next");
    FAIL_DIRECTORY_SYNC.with(|fail| fail.set(false));
    let error = result.unwrap_err().to_string();
    assert!(error.contains(&dir.display().to_string()), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), b"next");
}

#[cfg(unix)]
#[test]
fn a_private_write_tightens_an_open_file_and_a_plain_one_keeps_its_mode() {
    let dir = ScratchDir::new();
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join("mode");
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    atomic_write(&path, b"plain").unwrap();
    assert_eq!(mode(&path), 0o640, "일반 교체는 기존 권한을 지켜야 합니다");
    atomic_write_private(&path, b"private").unwrap();
    assert_eq!(
        mode(&path),
        0o600,
        "비공개 교체는 소유자만 읽게 해야 합니다"
    );
}

#[cfg(windows)]
#[test]
fn rewriting_a_private_file_keeps_its_acl() {
    let dir = ScratchDir::new();
    let path = dir.join("acl");
    atomic_write_private(&path, b"control_token = \"a\"\n").unwrap();
    let private = access_rules(&path).unwrap();
    assert_eq!(private, private_rules(&path).unwrap());

    atomic_write(&path, b"control_token = \"b\"\n").unwrap();

    let rules = access_rules(&path).unwrap();
    assert_eq!(rules, private);
}

#[cfg(windows)]
#[test]
fn windows_replace_retries_only_transient_file_conflicts() {
    for raw_error in [5, 32, 33] {
        let mut attempts = 0;
        retry_windows_replace(|| {
            attempts += 1;
            if attempts < 3 {
                Err(io::Error::from_raw_os_error(raw_error))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(attempts, 3);
    }

    let mut exhausted_attempts = 0;
    let error = retry_windows_replace(|| {
        exhausted_attempts += 1;
        Err(io::Error::from_raw_os_error(32))
    })
    .unwrap_err();
    assert_eq!(exhausted_attempts, 9);
    assert_eq!(error.raw_os_error(), Some(32));

    let mut permanent_attempts = 0;
    let error = retry_windows_replace(|| {
        permanent_attempts += 1;
        Err(io::Error::from_raw_os_error(87))
    })
    .unwrap_err();
    assert_eq!(permanent_attempts, 1);
    assert_eq!(error.raw_os_error(), Some(87));
}

#[cfg(windows)]
#[test]
fn a_new_private_file_is_created_with_the_private_acl() {
    let dir = ScratchDir::new();
    for how in [PrivateOpen::CreateNew, PrivateOpen::Append] {
        let path = dir.join(format!("{how:?}"));
        let expected = private_rules(&path).unwrap();
        open_private(&path, how).unwrap().write_all(b"x").unwrap();
        assert_eq!(access_rules(&path).unwrap(), expected, "{how:?}");
    }
}

#[cfg(windows)]
#[test]
fn appending_keeps_the_acl_of_an_existing_file() {
    let dir = ScratchDir::new();
    let path = dir.join("append");
    std::fs::write(&path, b"a").unwrap();
    let inherited = access_rules(&path).unwrap();
    assert_ne!(inherited, private_rules(&path).unwrap());
    open_private(&path, PrivateOpen::Append)
        .unwrap()
        .write_all(b"b")
        .unwrap();
    assert_eq!(access_rules(&path).unwrap(), inherited);
    assert_eq!(std::fs::read(&path).unwrap(), b"ab");
}

#[cfg(windows)]
#[test]
fn a_replacement_starts_with_the_acl_of_the_file_it_replaces() {
    let dir = ScratchDir::new();
    let private = dir.join("private");
    std::fs::write(&private, b"secret").unwrap();
    restrict_to_owner(&private).unwrap();
    assert_eq!(
        access_rules(&private).unwrap(),
        private_rules(&private).unwrap()
    );

    let plain = dir.join("plain");
    std::fs::write(&plain, b"public").unwrap();

    for template in [&private, &plain] {
        let replacement = template.with_extension("replacement");
        drop(create_new_like(&replacement, template).unwrap());
        assert_eq!(
            access_rules(&replacement).unwrap(),
            access_rules(template).unwrap()
        );
    }

    let missing = dir.join("missing");
    let replacement = dir.join("replacement");
    drop(create_new_like(&replacement, &missing).unwrap());
    assert_eq!(
        access_rules(&replacement).unwrap(),
        access_rules(&plain).unwrap()
    );
}

#[cfg(windows)]
#[test]
fn a_private_acl_from_before_accounts_were_named_gains_the_running_account() {
    let dir = ScratchDir::new();
    let old = dir.join("old");
    std::fs::write(&old, b"secret").unwrap();
    windows::Descriptor::from_sddl("D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)")
        .unwrap()
        .apply(&old)
        .unwrap();
    let replacement = dir.join("replacement");
    drop(create_new_like(&replacement, &old).unwrap());
    let rules = access_rules(&replacement).unwrap();
    let expected = private_rules(&replacement).unwrap();
    let sorted = |sddl: &str| {
        let mut rules: Vec<String> = sddl.split('(').map(str::to_string).collect();
        rules.sort();
        rules
    };
    assert_eq!(sorted(&rules), sorted(&expected));
}

#[cfg(windows)]
#[test]
fn a_replacement_copies_an_acl_that_does_not_inherit_automatically() {
    // SetFileSecurityW leaves out the auto-inherited flag, as some CI runners' folders do.
    let folder = ScratchDir::new();
    windows::Descriptor::from_sddl("D:(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)")
        .unwrap()
        .apply(&folder)
        .unwrap();
    let template = folder.join("template");
    std::fs::write(&template, b"x").unwrap();
    let replacement = folder.join("replacement");
    drop(create_new_like(&replacement, &template).unwrap());
    let rules = (
        access_rules(&template).unwrap(),
        access_rules(&replacement).unwrap(),
    );
    assert_eq!(rules.1, rules.0);
}

#[cfg(unix)]
#[test]
fn a_private_folder_and_those_made_above_it_are_mode_0700() {
    let dir = ScratchDir::new();
    let inner = dir.join("outer/inner");
    create_dir_private(&inner).unwrap();
    assert_eq!(mode(inner.parent().unwrap()), 0o700);
    assert_eq!(mode(&inner), 0o700);
}

#[cfg(unix)]
#[test]
fn a_new_private_file_is_mode_0600_and_appending_keeps_an_existing_mode() {
    let dir = ScratchDir::new();
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join("new");
    drop(open_private(&path, PrivateOpen::CreateNew).unwrap());
    assert_eq!(mode(&path), 0o600);
    std::fs::remove_file(&path).unwrap();

    drop(open_private(&path, PrivateOpen::Append).unwrap());
    assert_eq!(mode(&path), 0o600);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    open_private(&path, PrivateOpen::Append)
        .unwrap()
        .write_all(b"x")
        .unwrap();
    assert_eq!(mode(&path), 0o640);
}

#[test]
fn creating_a_private_file_refuses_an_existing_path() {
    let dir = ScratchDir::new();
    let path = dir.join("exists");
    std::fs::write(&path, b"keep").unwrap();
    let error = open_private(&path, PrivateOpen::CreateNew).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");
}

#[test]
fn an_unnamed_file_is_out_of_reach_and_gone_once_closed() {
    let dir = ScratchDir::new();
    let names = || -> Vec<_> {
        let entries = std::fs::read_dir(&*dir).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    let file = unnamed_copy(&dir, b"held".as_slice()).unwrap();
    assert_eq!(io::read_to_string(&file).unwrap(), "held");
    for name in names() {
        assert!(File::open(name).is_err(), "쥐고 있는 파일이 열립니다");
    }
    drop(file);
    assert!(names().is_empty(), "닫은 파일이 남았습니다");
}

#[test]
fn bounded_text_reader_rejects_oversized_and_invalid_utf8_files() {
    let dir = ScratchDir::new();
    let path = dir.join("bounded-text");
    std::fs::write(&path, b"12345").unwrap();
    let error = read_text_limited(&path, 4).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
    assert_eq!(read_text_limited(&path, 5).unwrap(), "12345");
    assert_eq!(read_bytes_limited(&path, u64::MAX).unwrap(), b"12345");
    std::fs::write(&path, [0xff]).unwrap();
    assert!(read_text_limited(&path, 5).is_err());
}

#[test]
fn operator_files_are_read_only_when_regular() {
    let dir = ScratchDir::new();
    let path = dir.join("operator");
    std::fs::write(&path, b"12345").unwrap();
    assert_eq!(read_regular(&path).unwrap(), b"12345");
    assert_eq!(read_regular_text(&path).unwrap(), "12345");
    assert_eq!(
        read_regular(&dir.join("missing")).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(read_regular(&dir).is_err(), "디렉터리를 파일로 읽었습니다");
    std::fs::write(&path, [0xff]).unwrap();
    assert_eq!(
        read_regular_text(&path).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn a_file_is_read_only_into_memory_its_share_has() {
    use crate::memory::Budget;

    let dir = ScratchDir::new();
    let path = dir.join("paid");
    for len in [0, 1, 31, 32, 33, 5000] {
        let content = vec![7; len];
        std::fs::write(&path, &content).unwrap();
        let budget = std::sync::Arc::new(Budget::new(len + 1));
        let read = read_paid(&path, Share::new(budget.clone())).unwrap();
        assert_eq!(*read, content);
        assert_eq!(budget.used(), read.capacity(), "{len}바이트 파일");
        drop(read);
        assert_eq!(budget.used(), 0);
        if len > 0 {
            let budget = std::sync::Arc::new(Budget::new(len - 1));
            let error = read_paid(&path, Share::new(budget)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        }
    }
    let share = Share::new(std::sync::Arc::new(Budget::new(1 << 20)));
    assert!(
        read_paid(&dir, share).is_err(),
        "디렉터리를 파일로 읽었습니다"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_file_longer_than_the_system_says_is_read_whole() {
    let path = Path::new("/proc/version");
    assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
    let share = Share::new(std::sync::Arc::new(crate::memory::Budget::new(1 << 20)));
    assert_eq!(
        *read_paid(path, share).unwrap(),
        std::fs::read(path).unwrap()
    );
}

#[cfg(unix)]
#[test]
fn operator_files_refuse_fifos_and_devices_without_waiting() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::mpsc::RecvTimeoutError;

    use crate::test_time::WAIT;

    let dir = ScratchDir::new();
    let fifo = dir.join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo reads only the NUL-terminated path, which outlives the call.
    let made = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
    assert_eq!(made, 0, "{}", io::Error::last_os_error());
    let late_writer = fifo.clone();
    let (returned, waiting) = std::sync::mpsc::channel::<()>();
    let late = std::thread::spawn(move || {
        let waits = waiting.recv_timeout(WAIT) == Err(RecvTimeoutError::Timeout);
        if waits {
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(late_writer);
        }
        waits
    });
    let error = read_regular(&fifo).unwrap_err();
    drop(returned);
    assert!(
        !late.join().unwrap(),
        "FIFO 를 여는 데서 쓰는 쪽을 기다렸습니다"
    );
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        read_regular(Path::new("/dev/null")).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
