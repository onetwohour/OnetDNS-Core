use super::{
    civil_from_days, event_code, fallback_event_code, field_text, fields, format_utc, human_line,
    json_line, split_body, Level,
};
use std::sync::atomic::AtomicU64;

/// Set in a child this module's tests start: the number of lines it logs.
const CHILD_LINES: &str = "ONETDNS_LOG_TEST_CHILD_LINES";

/// The body the log macros build from these arguments.
macro_rules! body {
    ($($rest:tt)+) => {{
        let mut body = String::new();
        crate::log_fields!(body, $($rest)+);
        body
    }};
}

#[test]
fn a_config_without_a_level_returns_to_the_startup_one() {
    use super::{level, set_level, set_level_or_default, DEFAULT};
    use std::sync::atomic::Ordering;
    DEFAULT.store(Level::Warn as u8, Ordering::Relaxed);
    set_level_or_default(Some("debug"));
    let configured = level();
    set_level_or_default(None);
    let back = level();
    DEFAULT.store(Level::Info as u8, Ordering::Relaxed);
    set_level(Level::Info);
    assert_eq!(configured, Level::Debug);
    assert_eq!(back, Level::Warn, "시작할 때 정한 수준으로 돌아가지 않았다");
}

#[test]
/// The supervisor and its workers share one stderr pipe; a line written in pieces would
/// interleave with another process's line.
fn lines_from_processes_sharing_stderr_stay_whole() {
    use std::io::Read as _;
    let exe = std::env::current_exe().unwrap();
    let (mut reader, writer) = std::io::pipe().unwrap();
    let children: Vec<_> = (0..2)
        .map(|_| {
            std::process::Command::new(&exe)
                .args(["--exact", "log::tests::logs_lines_for_a_parent_test"])
                .env(CHILD_LINES, "1000")
                .env("ONETDNS_LOG_FORMAT", "json")
                .env_remove("ONETDNS_LOG")
                .stdout(std::process::Stdio::null())
                .stderr(writer.try_clone().unwrap())
                .spawn()
                .unwrap()
        })
        .collect();
    drop(writer);
    let mut text = String::new();
    reader.read_to_string(&mut text).unwrap();
    for mut child in children {
        assert!(child.wait().unwrap().success(), "{text}");
    }
    let ours: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("log.shared_pipe"))
        .collect();
    let whole = ours
        .iter()
        .filter(|line| {
            line.starts_with("{\"ts\":\"")
                && line.ends_with("\"}}")
                && line.matches("{\"ts\"").count() == 1
        })
        .count();
    assert_eq!((ours.len(), whole), (2000, 2000));
}

#[test]
fn logs_lines_for_a_parent_test() {
    let Some(count) = std::env::var(CHILD_LINES)
        .ok()
        .and_then(|count| count.parse::<usize>().ok())
    else {
        return;
    };
    super::init();
    let filler = "x".repeat(200);
    for _ in 0..count {
        crate::info!(
            event = "log.shared_pipe",
            filler,
            "Line from a process sharing stderr"
        );
    }
}

#[test]
fn sampled_keeps_powers_of_two() {
    let counter = AtomicU64::new(0);
    let logged: Vec<u64> = (0..20).filter_map(|_| super::sampled(&counter)).collect();
    assert_eq!(logged, [1, 2, 4, 8, 16]);
}

#[test]
fn human_line_shows_the_message_before_the_fields_and_never_repeats_the_event() {
    let body = body!(
        event = "do53.started",
        addr = "127.0.0.1:53",
        udp = true,
        "Listening for plain DNS"
    );
    let (raw, message) = split_body(&body);
    let code = event_code(raw);
    let fields = field_text(raw);
    assert_eq!(message, "Listening for plain DNS");
    assert_eq!(fields, "addr=127.0.0.1:53 udp=true");

    let line = human_line(
        "2026-08-02T00:00:00.000Z",
        Level::Info,
        code.unwrap(),
        message,
        &fields,
    );
    assert_eq!(
        line,
        "2026-08-02T00:00:00.000Z INFO  do53.started  Listening for plain DNS  addr=127.0.0.1:53 udp=true"
    );
    assert_eq!(line.matches("do53.started").count(), 1, "event는 한 번만");
    assert!(!line.contains("event="), "event= 필드는 앞자리로 올라간다");
}

#[test]
fn a_field_value_with_spaces_does_not_leak_into_the_message() {
    let body = body!(
        event = "cert.loaded",
        path = r"C:\Program Files\onetdns\a.pem",
        "인증서를 읽었습니다"
    );
    let (raw, message) = split_body(&body);
    assert_eq!(message, "인증서를 읽었습니다");
    assert_eq!(field_text(raw), r"path=C:\Program Files\onetdns\a.pem");
}

#[test]
fn a_value_cannot_add_a_field() {
    let body = body!(event = "zone.loaded", name = "a\u{2}admin=true", "Loaded");
    let (raw, _) = split_body(&body);
    assert_eq!(
        fields(raw).collect::<Vec<_>>(),
        [("name", r"a\x02admin=true")],
        "값 안의 구분 문자가 필드를 만들었다"
    );
}

#[test]
fn json_lines_keep_each_field_under_its_own_key() {
    let path = r#"C:\Program Files\"a".pem"#;
    let body = body!(
        event = "cert.loaded",
        path,
        count = 2,
        "인증서를 읽었습니다"
    );
    let (raw, message) = split_body(&body);
    let line = json_line(
        "2026-08-02T00:00:00.000Z",
        Level::Info,
        "cert.loaded",
        "onetdns_core::log",
        ("log.rs", 1),
        raw,
        message,
    );
    let json = crate::json::parse(&line).unwrap();
    fn text(value: Option<&crate::json::Json>) -> Option<&str> {
        value.and_then(crate::json::Json::as_str)
    }
    assert_eq!(
        text(json.get("message")),
        Some("인증서를 읽었습니다"),
        "message 에 필드가 섞였다"
    );
    let fields = json.get("fields").unwrap();
    assert_eq!(text(fields.get("path")), Some(path));
    assert_eq!(text(fields.get("count")), Some("2"));
    assert!(fields.get("event").is_none(), "event 가 fields 에 남았다");
}

#[test]
fn a_sink_takes_the_line_apart_until_it_is_cleared() {
    use std::sync::{Arc, Mutex};
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink_seen = seen.clone();
    super::set_sink(Some(Box::new(move |record| {
        sink_seen.lock().unwrap().push((
            record.level,
            record.event.to_string(),
            record.message.to_string(),
            record.fields.to_string(),
        ));
    })));
    let body = body!(event = "sink.test", path = "/x", "Read the file");
    super::emit_with_context(Level::Warn, "onetdns_core::log", "log.rs", 1, &body);
    super::set_sink(None);
    super::emit_with_context(Level::Warn, "onetdns_core::log", "log.rs", 1, &body);
    let seen = seen.lock().unwrap();
    let ours: Vec<_> = seen.iter().filter(|line| line.1 == "sink.test").collect();
    assert_eq!(
        ours,
        [&(
            Level::Warn,
            "sink.test".to_string(),
            "Read the file".to_string(),
            "path=/x".to_string()
        )]
    );
}

#[test]
fn warnings_end_with_the_fields() {
    let line = human_line(
        "2026-08-02T00:00:00.000Z",
        Level::Warn,
        "cert.reload_failed",
        "인증서를 다시 읽지 못했습니다",
        "path=/x",
    );
    assert_eq!(
        line,
        "2026-08-02T00:00:00.000Z WARN  cert.reload_failed  인증서를 다시 읽지 못했습니다  path=/x"
    );
}

#[test]
fn outside_input_cannot_forge_a_line_or_move_fields_into_the_message() {
    let name = "a\n2026-08-02T00:00:00.000Z ERROR  forged\u{1}x\u{1b}[2J\u{9b}.";
    let body = body!(event = "xfr.refused", zone = %name, "Refused {}", name);
    let (raw, message) = split_body(&body);
    let fields = field_text(raw);
    let line = human_line("t", Level::Warn, "xfr.refused", message, &fields);
    assert!(!line.chars().any(char::is_control), "{line:?}");
    let escaped = "a\\x0a2026-08-02T00:00:00.000Z ERROR  forged\\x01x\\x1b[2J\\x9b.";
    assert_eq!(message, format!("Refused {escaped}"));
    assert_eq!(fields, format!("zone={escaped}"));
}

#[test]
fn civil_from_days_matches_known_dates() {
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(10_957), (2000, 1, 1));
    assert_eq!(civil_from_days(10_957 + 59), (2000, 2, 29), "윤년 2/29");
    assert_eq!(civil_from_days(20_652), (2026, 7, 18));
    assert_eq!(civil_from_days(20_653), (2026, 7, 19));
}

#[test]
fn format_utc_shows_seconds_as_a_date_and_time() {
    assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    assert_eq!(format_utc(951_782_399), "2000-02-28T23:59:59Z");
    assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z", "윤년 2/29");
}

#[test]
fn structured_event_code_is_extracted() {
    let body = body!(event = "config.applied", count = 2, "설정 적용");
    assert_eq!(event_code(split_body(&body).0), Some("config.applied"));
    let body = body!(count = 2, "event=config.applied");
    assert_eq!(
        event_code(split_body(&body).0),
        None,
        "message 에서 event 를 읽었다"
    );
}

#[test]
fn fallback_event_code_is_stable_and_machine_readable() {
    assert_eq!(
        fallback_event_code("onetdns_control::metrics", Level::Warn),
        "onetdns_control.metrics.warn"
    );
}
