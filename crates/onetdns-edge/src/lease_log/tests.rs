use super::*;
use onetdns_core::test_scratch::ScratchDir;

/// The file a rewrite writes for `leases` leases.
fn whole(leases: usize) -> String {
    format!("HEADER\n{}", "lease\n".repeat(leases))
}

fn stage(log: &mut LeaseLog, leases: usize) -> Option<StagedWrite> {
    log.stage(leases, |_| whole(leases))
}

fn change(log: &mut LeaseLog) {
    log.note(|text, _| text.push_str("change\n"));
}

#[test]
fn a_change_adds_its_line_to_what_the_file_held() {
    let dir = ScratchDir::new();
    let path = dir.join("log.txt");
    let mut log = LeaseLog::new(path.clone());
    stage(&mut log, 2).unwrap().write().unwrap();
    assert!(
        stage(&mut log, 2).is_none(),
        "바뀐 것이 없으면 쓰지 않습니다"
    );
    change(&mut log);
    stage(&mut log, 2).unwrap().write().unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{}change\n", whole(2))
    );
}

#[test]
fn the_file_is_written_whole_once_it_would_hold_twice_the_lines_of_a_rewrite() {
    let dir = ScratchDir::new();
    let path = dir.join("log.txt");
    let mut log = LeaseLog::new(path.clone());
    stage(&mut log, 1).unwrap().write().unwrap();
    change(&mut log);
    stage(&mut log, 1).unwrap().write().unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{}change\n", whole(1))
    );
    change(&mut log);
    stage(&mut log, 1).unwrap().write().unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        whole(1),
        "임대 수의 두 배를 넘는 줄은 다시 써서 줄여야 합니다"
    );
}

#[test]
fn a_wall_clock_moved_against_uptime_writes_the_file_whole() {
    let dir = ScratchDir::new();
    let path = dir.join("log.txt");
    let mut log = LeaseLog::new(path.clone());
    stage(&mut log, 1).unwrap().write().unwrap();

    // As if the wall clock was an hour behind when the file was written.
    let now = Clocks::now();
    log.clocks = Clocks {
        wall: now.wall - 3_600,
        ..now
    };
    stage(&mut log, 1)
        .expect("벽시계가 움직이면 파일에 쓴 시각이 틀리므로 다시 써야 합니다")
        .write()
        .unwrap();
    assert!(stage(&mut log, 1).is_none());
}

#[test]
fn after_a_failed_write_the_next_save_writes_the_file_whole() {
    let dir = ScratchDir::new();
    let path = dir.join("log.txt");
    let mut log = LeaseLog::new(path.clone());
    stage(&mut log, 4).unwrap().write().unwrap();
    change(&mut log);
    let first = stage(&mut log, 4).unwrap();
    change(&mut log);
    let second = stage(&mut log, 4).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(
        first.write().is_err(),
        "지워진 파일에 줄만 쓰면 앞의 임대를 잃습니다"
    );
    assert!(
        second.write().is_err(),
        "실패한 쓰기가 가져가 잃은 줄을 쓴 것으로 알리면 안 됩니다"
    );
    stage(&mut log, 4)
        .expect("쓰기가 실패한 뒤에는 바뀐 것이 없어도 파일을 통째로 써야 합니다")
        .write()
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), whole(4));
}
