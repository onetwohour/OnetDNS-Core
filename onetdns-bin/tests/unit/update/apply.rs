#[cfg(target_os = "linux")]
#[test]
/// The child that another thread forked, holding the write handle until it execs, is simulated
/// by this process holding a handle and closing it shortly after. The kernel refuses execution
/// while any process has the file open for writing.
fn spawn_retries_while_the_file_is_open_for_writing() {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let scratch = onetdns_core::test_scratch::ScratchDir::new();
    let path = scratch.join("script");
    let mut file = std::fs::File::create(&path).expect("스크립트");
    file.write_all(b"#!/bin/sh\nexit 0\n")
        .expect("스크립트 쓰기");
    file.set_permissions(std::fs::Permissions::from_mode(0o755))
        .expect("실행 권한");

    let refused = Command::new(&path).spawn();
    assert_eq!(
        refused.err().and_then(|error| error.raw_os_error()),
        Some(libc::ETXTBSY),
        "쓰기로 열린 파일의 실행이 거부되지 않아 재시도를 확인할 수 없습니다"
    );

    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        drop(file);
    });
    let mut child = spawn(&mut Command::new(&path)).expect("핸들이 닫힌 뒤의 실행");
    assert!(child.wait().expect("스크립트 종료").success());
    release.join().expect("핸들을 닫는 스레드");
}

#[test]
fn a_failed_replacement_keeps_what_a_rollback_needs() {
    use super::*;
    use sha2::{Digest, Sha256};

    let scratch = onetdns_core::test_scratch::ScratchDir::new();
    let install = crate::update::testing::install_in(&scratch);
    std::fs::write(install.path(), b"current").expect("설치 경로");
    std::fs::write(install.previous(), b"earlier").expect(".previous");
    let lock = install.lock(Duration::ZERO).expect("잠금");
    let committed = Record {
        state: State::Committed,
        from: "0.9.0".to_string(),
        to: VERSION.to_string(),
        from_sha256: Sha256::digest(b"earlier").into(),
        to_sha256: Sha256::digest(b"current").into(),
        reason: None,
    };
    install.write_record(&lock, &committed).expect("확정 기록");
    let pending = Record {
        state: State::Pending,
        from: VERSION.to_string(),
        to: "9.9.9".to_string(),
        from_sha256: committed.to_sha256,
        to_sha256: [0; 32],
        reason: None,
    };
    assert!(
        swap(&install, &lock, pending).is_err(),
        "맞바꿀 .new 가 없습니다"
    );
    let kept = install
        .read_record()
        .expect("기록 읽기")
        .as_deref()
        .and_then(Record::parse);
    assert_eq!(kept, Some(committed));
    assert_eq!(
        std::fs::read(install.previous()).expect(".previous"),
        b"earlier"
    );
    assert_eq!(
        std::fs::read(install.path()).expect("설치 경로"),
        b"current"
    );
    assert!(!install.retired().exists());
}
