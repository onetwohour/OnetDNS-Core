use std::process::{Command, Stdio};

/// Set in a child the detection test starts.
const CHILD: &str = "ONETDNS_SYSTEM_LOG_TEST_CHILD";

#[test]
fn a_process_sees_whether_its_stderr_goes_nowhere() {
    let discarded = |stderr: Stdio| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "system_log::tests::reports_where_stderr_goes",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .stderr(stderr)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout).contains("discarded=true")
    };
    assert!(
        !discarded(Stdio::piped()),
        "파이프로 받는 stderr 를 버려진 것으로 봤다"
    );
    #[cfg(unix)]
    assert!(
        discarded(Stdio::null()),
        "/dev/null 로 가는 stderr 를 알아보지 못했다"
    );
}

#[test]
fn reports_where_stderr_goes() {
    if std::env::var_os(CHILD).is_some() {
        println!("discarded={}", super::stderr_discarded());
    }
}

#[cfg(windows)]
#[test]
fn the_event_log_opens_without_writing() {
    assert!(
        super::SystemLog::open().is_some(),
        "이벤트 로그를 열지 못했다"
    );
}
