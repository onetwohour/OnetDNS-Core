use super::*;

const OLD: [u8; 32] = [0x11; 32];
const NEW: [u8; 32] = [0x22; 32];
const OTHER: [u8; 32] = [0x33; 32];

fn record(state: State) -> Record {
    Record {
        state,
        from: "0.1.0-alpha.5".to_string(),
        to: "0.1.0-alpha.6".to_string(),
        from_sha256: OLD,
        to_sha256: NEW,
        reason: (state == State::Reverted).then(|| "not ready within 120 s".to_string()),
    }
}

#[test]
fn records_round_trip() {
    for state in [
        State::Pending,
        State::Trial,
        State::Committed,
        State::Reverted,
    ] {
        let written = record(state);
        assert_eq!(Record::parse(&written.encode()), Some(written));
    }
    let mut multiline = record(State::Reverted);
    multiline.reason = Some("line one\nline two\r\n".to_string());
    let reread = Record::parse(&multiline.encode()).expect("이유가 여러 줄인 기록");
    assert_eq!(reread.reason.as_deref(), Some("line one line two  "));
}

#[test]
fn records_outside_the_contract_are_not_read() {
    let good = record(State::Pending).encode();
    let reverted = record(State::Reverted).encode();
    let cases = [
        ("빈 기록", String::new()),
        ("다른 계약 번호", good.replace("format=1", "format=2")),
        ("계약 번호 없음", good.replace("format=1\n", "")),
        ("모르는 상태", good.replace("state=pending", "state=done")),
        ("겹친 키", format!("{good}state=trial\n")),
        (
            "해시 없음",
            good.lines()
                .filter(|line| !line.starts_with("to_sha256"))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        ("버전이 아님", good.replace("to=0.1.0-alpha.6", "to=latest")),
        (
            "대문자 해시",
            good.replace(&"22".repeat(32), &"AA".repeat(32)),
        ),
        (
            "이유 없는 되돌림",
            reverted
                .lines()
                .filter(|line| !line.starts_with("reason"))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        ("이유 붙은 대기", format!("{good}reason=x\n")),
        (
            "빈 이유",
            reverted.replace("reason=not ready within 120 s", "reason="),
        ),
        ("등호 없는 줄", format!("{good}garbage\n")),
        ("빈 줄", good.replace("\nstate", "\n\nstate")),
    ];
    for (name, text) in cases {
        assert_eq!(Record::parse(&text), None, "{name}");
    }
}

#[test]
/// Any mismatched version or hash means a stale record.
fn startup_actions_follow_the_table() {
    let from = "0.1.0-alpha.5";
    let to = "0.1.0-alpha.6";
    let table = [
        (State::Pending, to, NEW, StartupAction::StartTrial),
        (State::Pending, from, NEW, StartupAction::AwaitActivation),
        (State::Trial, to, NEW, StartupAction::Revert),
        (State::Committed, to, NEW, StartupAction::Keep),
        (State::Reverted, from, OLD, StartupAction::ReportReverted),
        (State::Pending, from, OLD, StartupAction::Discard),
        (State::Pending, to, OLD, StartupAction::Discard),
        (State::Trial, from, OLD, StartupAction::Discard),
        (State::Trial, from, NEW, StartupAction::Discard),
        (State::Committed, from, OLD, StartupAction::Discard),
        (State::Committed, to, OTHER, StartupAction::Discard),
        (State::Reverted, to, NEW, StartupAction::Discard),
        (State::Reverted, from, NEW, StartupAction::Discard),
        (State::Pending, "0.1.0-alpha.7", NEW, StartupAction::Discard),
    ];
    for (state, own, installed, expected) in table {
        assert_eq!(
            record(state).startup_action(own, &installed),
            expected,
            "{state:?} own={own} installed={:02x}",
            installed[0]
        );
    }
}

#[test]
/// The record is written before the swap. A crash before the swap leaves the old executable, so
/// only the record is removed; a crash after the swap but before startup starts the new version
/// on trial; a crash during the trial makes the restarted new version revert.
fn crashes_between_steps_resolve_to_a_consistent_state() {
    let pending = record(State::Pending);
    assert_eq!(
        pending.startup_action("0.1.0-alpha.5", &OLD),
        StartupAction::Discard,
        "기록을 쓴 뒤 맞바꾸기 전에 죽음"
    );
    assert_eq!(
        pending.startup_action("0.1.0-alpha.6", &NEW),
        StartupAction::StartTrial,
        "맞바꾼 뒤 기동 전에 죽음"
    );
    assert_eq!(
        record(State::Trial).startup_action("0.1.0-alpha.6", &NEW),
        StartupAction::Revert,
        "확정하기 전에 죽음"
    );
    assert_eq!(
        record(State::Trial).startup_action("0.1.0-alpha.5", &OLD),
        StartupAction::Discard,
        "되돌려 놓고 기록을 고치기 전에 죽음"
    );
}
