use super::*;
use crate::update::testing::install_in;
use onetdns_core::test_scratch::ScratchDir;

/// Startup decisions only look at hashes, so it need not be executable.
const NEW: &[u8] = b"new executable";
const OLD: &[u8] = b"old executable";

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Lives until exit, like the install path chosen at process start.
fn installed_in(scratch: &std::path::Path) -> &'static Install {
    Box::leak(Box::new(install_in(scratch)))
}

/// Writes a record in this state into a directory as an update leaves it right after the swap.
/// Both executables are recorded with this binary's version.
fn swapped(scratch: &std::path::Path, state: State) -> &'static Install {
    let install = installed_in(scratch);
    std::fs::write(install.path(), NEW).expect("설치 경로");
    std::fs::write(install.previous(), OLD).expect(".previous");
    let record = Record {
        state,
        from: VERSION.to_string(),
        to: VERSION.to_string(),
        from_sha256: sha256(OLD),
        to_sha256: sha256(NEW),
        reason: (state == State::Reverted).then(|| "earlier".to_string()),
    };
    std::fs::write(install.record_path(), record.encode()).expect("기록");
    install
}

fn stored(install: &Install) -> Option<Record> {
    install
        .read_record()
        .expect("기록 읽기")
        .and_then(|text| Record::parse(&text))
}

fn stored_state(install: &Install) -> Option<State> {
    stored(install).map(|record| record.state)
}

/// For tests where no other process holds the lock.
fn start(install: &'static Install) -> Startup {
    process(install, &mut || panic!("잠금을 기다릴 일이 없습니다"))
}

#[test]
fn nothing_to_process_leaves_the_directory_alone() {
    let scratch = ScratchDir::new();
    let install = installed_in(&scratch);
    std::fs::write(install.path(), NEW).expect("설치 경로");
    assert!(matches!(start(install), Startup::Normal));
    let names: Vec<_> = std::fs::read_dir(&scratch)
        .expect("디렉터리")
        .map(|entry| entry.expect("항목").file_name())
        .collect();
    assert_eq!(
        names,
        [install.path().file_name().expect("이름").to_os_string()]
    );
}

#[test]
fn pending_update_is_tried_out_and_committed() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Pending);
    let Startup::Trial(trial) = start(install) else {
        panic!("시험을 시작해야 합니다");
    };
    assert_eq!(stored_state(install), Some(State::Trial));
    assert!(!trial.expired());
    assert!(
        matches!(install.lock(Duration::ZERO), Err(LockError::Busy)),
        "시험하는 동안에는 잠금을 쥐어야 합니다"
    );
    assert!(trial.commit().is_ok(), "확정");
    assert_eq!(stored_state(install), Some(State::Committed));
    assert_eq!(std::fs::read(install.path()).expect("설치 경로"), NEW);
    assert_eq!(std::fs::read(install.previous()).expect(".previous"), OLD);
    install.lock(Duration::ZERO).expect("확정한 뒤의 잠금");

    assert!(matches!(start(install), Startup::Normal));
    assert_eq!(
        stored_state(install),
        Some(State::Committed),
        "확정한 기록은 되돌리기에 쓰도록 남긴다"
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn a_successor_is_tried_out_only_as_the_version_swapped_in() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Pending);
    assert!(successor_trial(install, Some("999.0.0")).is_err());
    assert_eq!(stored_state(install), Some(State::Pending));

    let held = install.lock(Duration::ZERO).expect("잠금");
    assert!(
        successor_trial(install, Some(VERSION)).is_err(),
        "다른 적용이 잠금을 쥐고 있습니다"
    );
    drop(held);

    let trial = successor_trial(install, Some(VERSION)).expect("시험");
    assert_eq!(stored_state(install), Some(State::Trial));
    assert!(
        successor_trial(install, Some(VERSION)).is_err(),
        "시험 중에는 다시 시작하지 않습니다"
    );
    assert!(trial.commit().is_ok(), "확정");
    assert_eq!(stored_state(install), Some(State::Committed));
    assert!(
        successor_trial(install, Some(VERSION)).is_err(),
        "확정한 업데이트는 시험하지 않습니다"
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn the_version_swapped_in_is_tried_out_before_it_starts() {
    let scratch = ScratchDir::new();
    let install = installed_in(&scratch);
    std::fs::write(install.path(), b"replaced by hand").expect("설치 경로");
    let record = Record {
        state: State::Pending,
        from: VERSION.to_string(),
        to: "999.0.0".to_string(),
        from_sha256: sha256(OLD),
        to_sha256: sha256(NEW),
        reason: None,
    };
    std::fs::write(install.record_path(), record.encode()).expect("기록");
    assert!(
        successor_trial(install, None).is_err(),
        "기록과 다른 실행 파일입니다"
    );
    std::fs::write(install.path(), NEW).expect("설치 경로");
    let trial = successor_trial(install, None).expect("기록이 말하는 버전의 시험");
    assert_eq!(trial.record.to, "999.0.0");
    assert_eq!(stored_state(install), Some(State::Trial));
}

#[test]
fn a_commit_it_could_not_write_leaves_the_trial_open() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Pending);
    let Startup::Trial(mut trial) = start(install) else {
        panic!("시험을 시작해야 합니다");
    };
    trial.handle = File::open(install.record_path()).expect("읽기 전용 핸들");
    let Err((trial, _)) = trial.commit() else {
        panic!("읽기 전용 핸들로는 확정하지 못합니다");
    };
    assert_eq!(stored_state(install), Some(State::Trial));
    assert!(
        matches!(install.lock(Duration::ZERO), Err(LockError::Busy)),
        "돌려받은 시험이 잠금을 쥡니다"
    );
    assert!(trial.revert("확정을 기록하지 못했습니다").is_ok());
    assert_eq!(stored_state(install), Some(State::Reverted));
}

#[test]
fn a_trial_it_could_not_revert_counts_its_deadline_again() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Pending);
    let Startup::Trial(trial) = start(install) else {
        panic!("시험을 시작해야 합니다");
    };
    std::fs::remove_file(install.previous()).expect(".previous 지우기");
    let failed_at = Instant::now();
    let Err(trial) = trial.revert_expired() else {
        panic!("되돌릴 .previous 가 없습니다");
    };
    assert!(trial.started >= failed_at, "기한을 다시 셉니다");
    assert_eq!(stored_state(install), Some(State::Trial));
    assert!(
        matches!(install.lock(Duration::ZERO), Err(LockError::Busy)),
        "시험이 잠금을 계속 쥡니다"
    );

    std::fs::write(install.previous(), OLD).expect(".previous");
    assert!(trial.revert_expired().is_ok());
    assert_eq!(std::fs::read(install.path()).expect("설치 경로"), OLD);
    assert_eq!(stored_state(install), Some(State::Reverted));
}

#[test]
/// The previous version restarted before the new one ran.
fn pending_update_waits_while_the_previous_version_runs() {
    let scratch = ScratchDir::new();
    let install = installed_in(&scratch);
    std::fs::write(install.path(), NEW).expect("설치 경로");
    let record = Record {
        state: State::Pending,
        from: VERSION.to_string(),
        to: "999.0.0".to_string(),
        from_sha256: sha256(OLD),
        to_sha256: sha256(NEW),
        reason: None,
    };
    std::fs::write(install.record_path(), record.encode()).expect("기록");
    assert!(matches!(start(install), Startup::Normal));
    assert_eq!(stored(install), Some(record));
}

#[test]
fn unfinished_trial_is_reverted_at_the_next_start() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Trial);
    assert!(matches!(start(install), Startup::Reverted));
    assert_eq!(std::fs::read(install.path()).expect("설치 경로"), OLD);
    assert!(!install.previous().exists());
    let record = stored(install).expect("되돌린 기록");
    assert_eq!(record.state, State::Reverted);
    assert_eq!(
        record.reason.as_deref(),
        Some("The new version stopped before it became ready")
    );

    assert!(matches!(start(install), Startup::Normal));
    assert_eq!(stored(install), Some(record), "되돌린 기록은 남긴다");
    assert!(
        !install.failed().exists(),
        "Windows 가 옮겨 둔 실패한 실행 파일은 지워야 합니다"
    );
}

#[test]
/// Not reverted when .previous changed or is missing; keeping the record lets the next start
/// try again.
fn trial_that_cannot_be_reverted_keeps_its_record() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Trial);
    std::fs::write(install.previous(), b"changed by hand").expect(".previous");
    assert!(matches!(start(install), Startup::Normal));
    assert_eq!(std::fs::read(install.path()).expect("설치 경로"), NEW);
    assert_eq!(stored_state(install), Some(State::Trial));

    std::fs::remove_file(install.previous()).expect(".previous 지우기");
    assert!(matches!(start(install), Startup::Normal));
    assert_eq!(stored_state(install), Some(State::Trial));
}

#[test]
fn expired_trial_is_reverted_with_the_deadline_as_reason() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Pending);
    let Startup::Trial(trial) = start(install) else {
        panic!("시험을 시작해야 합니다");
    };
    assert!(trial.revert_expired().is_ok());
    assert_eq!(std::fs::read(install.path()).expect("설치 경로"), OLD);
    let record = stored(install).expect("되돌린 기록");
    assert_eq!(record.state, State::Reverted);
    assert_eq!(
        record.reason.as_deref(),
        Some("The new version did not become ready before the trial deadline")
    );
    install.lock(Duration::ZERO).expect("되돌린 뒤의 잠금");
}

#[test]
/// Must be the only test using this process's trial slot; two would run concurrently and take
/// each other's trials.
fn error_before_ready_reverts_the_active_trial_once() {
    let scratch = ScratchDir::new();
    let install = swapped(&scratch, State::Pending);
    let Startup::Trial(trial) = start(install) else {
        panic!("시험을 시작해야 합니다");
    };
    hold(trial);
    assert!(revert_after_error(&"bind failed"));
    assert!(!revert_after_error(&"bind failed"), "이미 되돌린 시험");
    commit_active();
    let record = stored(install).expect("되돌린 기록");
    assert_eq!(record.state, State::Reverted);
    assert_eq!(
        record.reason.as_deref(),
        Some("The new version stopped with an error before it became ready: bind failed")
    );
}

#[test]
/// A broken record, and a committed record pointing at a hand-replaced executable.
fn stale_records_and_leftovers_are_removed() {
    let scratch = ScratchDir::new();
    let install = installed_in(&scratch);
    std::fs::write(install.path(), NEW).expect("설치 경로");
    std::fs::write(install.record_path(), "garbage").expect("깨진 기록");
    std::fs::write(install.staged(), b"half written").expect(".new");
    assert!(matches!(start(install), Startup::Normal));
    assert!(!install.record_path().exists(), "깨진 기록");
    assert!(!install.staged().exists(), "남은 .new");

    let install = swapped(&scratch, State::Committed);
    std::fs::write(install.path(), b"replaced by hand").expect("손으로 바꾼 실행 파일");
    assert!(matches!(start(install), Startup::Normal));
    assert!(!install.record_path().exists(), "맞지 않는 확정 기록");
}
