use super::super::{AuditContext, AuditLog};
use super::*;
use onetdns_core::test_scratch::ScratchDir;

fn record_as(log: &AuditLog, role: Option<Role>, path: &str) {
    log.record_detail(
        AuditContext {
            role,
            actor: "operator",
            method: "POST",
            path,
            peer: "192.0.2.1",
            status: 200,
        },
        String::new(),
    );
}

fn record(log: &AuditLog, path: &str) {
    record_as(log, Some(Role::Admin), path);
}

fn paths(ring: &std::sync::Mutex<super::super::Ring>) -> Vec<String> {
    let ring = ring.lock().unwrap();
    ring.entries
        .iter()
        .map(|entry| entry.path.clone())
        .collect()
}

fn authenticated(log: &AuditLog) -> Vec<String> {
    paths(&log.rings.authenticated)
}

fn saving(dir: &Path, cap: usize) -> AuditLog {
    let log = AuditLog::in_dir(dir, cap);
    log.start_saving();
    log
}

/// Each authenticated file, older first, as its lines run.
fn saved(dir: &Path) -> [Vec<String>; 2] {
    let path = dir.join("audit.jsonl");
    [previous(&path), path].map(|path| {
        let mut kept = VecDeque::new();
        read(&path, usize::MAX, &mut kept);
        kept.into_iter().map(|entry| entry.path).collect()
    })
}

#[test]
fn a_reopened_log_shows_the_entries_it_kept() {
    let dir = ScratchDir::new();
    let log = saving(&dir, 10);
    record(&log, "/v1/block");
    record_as(&log, None, "/v1/setup");
    record(&log, "/v1/allow");
    drop(log);

    let log = saving(&dir, 10);
    assert_eq!(authenticated(&log), ["/v1/block", "/v1/allow"]);
    assert_eq!(paths(&log.rings.unauthenticated), ["/v1/setup"]);
    let shown = log.json();
    assert!(shown.contains("\"actor\":\"operator\""), "{shown}");
    assert!(shown.contains("\"action\":\"create_or_run\""), "{shown}");
}

#[test]
/// Two files of `cap` lines each hold the last `cap` entries whenever there were that many.
fn the_files_hold_what_the_ring_shows_and_no_more() {
    let dir = ScratchDir::new();
    let log = saving(&dir, 2);
    for name in ["/v1/a", "/v1/b", "/v1/c", "/v1/d", "/v1/e"] {
        record(&log, name);
    }
    drop(log);

    let mut files: Vec<_> = std::fs::read_dir(&*dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, ["audit.jsonl", "audit.jsonl.1"]);
    assert_eq!(authenticated(&saving(&dir, 2)), ["/v1/d", "/v1/e"]);
}

#[test]
/// A crash during a write leaves part of a line; the entries around it still load.
fn a_torn_line_loses_only_itself() {
    let dir = ScratchDir::new();
    let log = saving(&dir, 10);
    record(&log, "/v1/block");
    drop(log);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("audit.jsonl"))
        .unwrap();
    file.write_all(b"{\"ts_ms\":1,\"actor\":\"oper").unwrap();
    drop(file);

    let log = saving(&dir, 10);
    record(&log, "/v1/allow");
    drop(log);
    assert_eq!(authenticated(&saving(&dir, 10)), ["/v1/block", "/v1/allow"]);
}

#[test]
/// A handoff that fails after the new process rotated the file. Each process reads the files
/// when it starts saving, so neither appends to a file the other moved away.
fn whoever_starts_saving_goes_on_from_what_the_other_saved() {
    let dir = ScratchDir::new();
    let old = saving(&dir, 3);
    let new = AuditLog::in_dir(&dir, 3);
    record(&old, "/v1/a1");
    record(&old, "/v1/a2");
    old.stop_saving();
    new.start_saving();
    assert_eq!(authenticated(&new), ["/v1/a1", "/v1/a2"]);
    for name in ["/v1/b1", "/v1/b2", "/v1/b3"] {
        record(&new, name);
    }
    new.stop_saving();
    old.start_saving();
    record(&old, "/v1/a3");
    assert_eq!(authenticated(&old), ["/v1/b2", "/v1/b3", "/v1/a3"]);
    assert_eq!(
        saved(&dir),
        [
            vec!["/v1/a1", "/v1/a2", "/v1/b1"],
            vec!["/v1/b2", "/v1/b3", "/v1/a3"]
        ]
    );
}

#[test]
fn a_log_that_is_not_saving_leaves_the_files_alone() {
    let dir = ScratchDir::new();
    let log = AuditLog::in_dir(&dir, 3);
    record(&log, "/v1/before");
    log.start_saving();
    record(&log, "/v1/saved");
    log.stop_saving();
    record(&log, "/v1/after");
    assert_eq!(saved(&dir), [vec![], vec!["/v1/saved"]]);
}

#[test]
fn a_line_with_an_unknown_role_is_not_loaded() {
    let line = "{\"ts_ms\":1,\"actor\":\"a\",\"role\":\"owner\",\"method\":\"POST\",\
                \"action\":\"create_or_run\",\"path\":\"/v1/block\",\"peer\":\"p\",\
                \"detail\":\"\",\"status\":200}";
    assert!(parse(line).is_none());
    assert!(parse(&line.replace("owner", "admin")).is_some());
}
