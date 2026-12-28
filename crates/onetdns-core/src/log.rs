//! Structured logging. Every line carries an `event=` code: messages change, but the code is a
//! stable contract that alerts and collectors match on. A line without one gets a code built
//! from the module path.

use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{OnceLock, PoisonError, RwLock};

use crate::json;
use crate::system_log::{self, SystemLog};

/// Lower is more severe; threshold checks rely on this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }
}

/// Separates fields from the message, so a field value with spaces (a path, say) does not run
/// into it. Never printed.
pub const MESSAGE_SEPARATOR: char = '\u{1}';

/// Ends each field, so a value with spaces stays one value. Never printed.
pub const FIELD_SEPARATOR: char = '\u{2}';

/// Writes text with control characters escaped. Field values and messages carry outside input
/// such as query names: a raw newline would forge a log line, a raw separator would move fields
/// into the message, and an escape sequence would reach the operator's terminal.
#[doc(hidden)]
pub struct Escaped<'a>(pub &'a mut String);

impl std::fmt::Write for Escaped<'_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        for ch in text.chars() {
            if ch.is_control() {
                write!(self.0, "\\x{:02x}", u32::from(ch))?;
            } else {
                self.0.push(ch);
            }
        }
        Ok(())
    }
}

/// Highest level printed. Read lock-free on the hot path.
static THRESHOLD: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// The level `ONETDNS_LOG` gave at startup, which a config without `log_level` goes back to.
static DEFAULT: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// 0 for one human-readable line, 1 for JSON Lines.
static FORMAT: AtomicU8 = AtomicU8::new(0);

/// A line handed to a sink in place of stderr. `fields` are `key=value` pairs separated by spaces.
pub struct Record<'a> {
    pub level: Level,
    pub timestamp: &'a str,
    pub event: &'a str,
    pub message: &'a str,
    pub fields: &'a str,
}

pub type Sink = Box<dyn Fn(&Record<'_>) + Send + Sync>;

static SINK: RwLock<Option<Sink>> = RwLock::new(None);

/// Lines go to `sink` instead of stderr until it is cleared with `None`. The sink must not log.
pub fn set_sink(sink: Option<Sink>) {
    *SINK.write().unwrap_or_else(PoisonError::into_inner) = sink;
}

pub fn json_format() -> bool {
    FORMAT.load(Ordering::Relaxed) == 1
}

/// Where lines go when stderr goes nowhere.
static SYSTEM: OnceLock<SystemLog> = OnceLock::new();

/// `ONETDNS_LOG` sets the level and `ONETDNS_LOG_FORMAT=json` (or `jsonl`) the format of stderr
/// lines. Unknown values fall back to the defaults so a typo does not stop startup. When stderr
/// goes nowhere, as under a Windows service or launchd, lines go to the system log instead.
pub fn init() {
    let v = std::env::var("ONETDNS_LOG")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let lvl = match v.as_str() {
        "error" => Level::Error,
        "warn" => Level::Warn,
        "debug" => Level::Debug,
        "trace" => Level::Trace,
        _ => Level::Info,
    };
    DEFAULT.store(lvl as u8, Ordering::Relaxed);
    THRESHOLD.store(lvl as u8, Ordering::Relaxed);
    let format = std::env::var("ONETDNS_LOG_FORMAT")
        .map(|value| {
            let value = value.trim();
            value.eq_ignore_ascii_case("json") || value.eq_ignore_ascii_case("jsonl")
        })
        .unwrap_or(false);
    FORMAT.store(u8::from(format), Ordering::Relaxed);
    if system_log::stderr_discarded() {
        if let Some(system) = SystemLog::open() {
            let _ = SYSTEM.set(system);
        }
    }
}

pub fn to_system_log() -> bool {
    SYSTEM.get().is_some()
}

/// Ignores an unknown level: resetting it would drop the logs someone is reading while
/// diagnosing.
pub fn set_level_str(s: &str) {
    let lvl = match s.trim().to_ascii_lowercase().as_str() {
        "error" => Level::Error,
        "warn" => Level::Warn,
        "info" => Level::Info,
        "debug" => Level::Debug,
        "trace" => Level::Trace,
        _ => return,
    };
    set_level(lvl);
}

pub fn set_level(level: Level) {
    THRESHOLD.store(level as u8, Ordering::Relaxed);
}

/// A config's `log_level`, or without one the level startup took from `ONETDNS_LOG`.
pub fn set_level_or_default(level: Option<&str>) {
    match level {
        Some(level) => set_level_str(level),
        None => THRESHOLD.store(DEFAULT.load(Ordering::Relaxed), Ordering::Relaxed),
    }
}

pub fn level() -> Level {
    match THRESHOLD.load(Ordering::Relaxed) {
        0 => Level::Error,
        1 => Level::Warn,
        2 => Level::Info,
        3 => Level::Debug,
        _ => Level::Trace,
    }
}

/// Checked before any argument is formatted, so a disabled level costs nothing.
#[inline]
pub fn enabled(level: Level) -> bool {
    (level as u8) <= THRESHOLD.load(Ordering::Relaxed)
}

/// Counts an occurrence and returns the count when it is the 1st, 2nd, 4th, ... one. Warnings
/// that outside requests can trigger go through this, so a flood of requests cannot flood the log.
pub fn sampled(counter: &AtomicU64) -> Option<u64> {
    let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
    count.is_power_of_two().then_some(count)
}

/// Writes each line with one write: stderr is unbuffered, so a formatted write would reach a pipe
/// shared with the supervisor and other workers in pieces that interleave with theirs. `target`
/// builds the fallback event code.
pub fn emit_with_context(level: Level, target: &str, file: &str, line: u32, body: &str) {
    let (raw_fields, message) = split_body(body);
    let fallback_event;
    let event = match event_code(raw_fields) {
        Some(code) => code,
        None => {
            fallback_event = fallback_event_code(target, level);
            &fallback_event
        }
    };
    let timestamp = utc_timestamp();
    let fields = field_text(raw_fields);

    if let Some(sink) = SINK.read().unwrap_or_else(PoisonError::into_inner).as_ref() {
        sink(&Record {
            level,
            timestamp: &timestamp,
            event,
            message,
            fields: &fields,
        });
        return;
    }
    if let Some(system) = SYSTEM.get() {
        let mut text = String::new();
        push_summary(&mut text, event, message, &fields);
        system.write(level, &text);
        return;
    }
    let mut text = if json_format() {
        json_line(
            &timestamp,
            level,
            event,
            target,
            (file, line),
            raw_fields,
            message,
        )
    } else {
        human_line(&timestamp, level, event, message, &fields)
    };
    text.push('\n');
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// Splits at the separator the macro wrote; without one the whole body is the message.
fn split_body(body: &str) -> (&str, &str) {
    match body.find(MESSAGE_SEPARATOR) {
        Some(at) => (
            &body[..at],
            body[at + MESSAGE_SEPARATOR.len_utf8()..].trim(),
        ),
        None => ("", body.trim()),
    }
}

/// An empty value counts as none.
fn event_code(raw_fields: &str) -> Option<&str> {
    raw_fields
        .split(FIELD_SEPARATOR)
        .find_map(|field| field.strip_prefix("event="))
        .filter(|value| !value.is_empty())
}

/// The fields as the macro wrote them, without the event code, which goes at the front.
fn fields(raw_fields: &str) -> impl Iterator<Item = (&str, &str)> {
    raw_fields
        .split(FIELD_SEPARATOR)
        .filter_map(|field| field.split_once('='))
        .filter(|(key, _)| *key != "event")
}

fn field_text(raw_fields: &str) -> String {
    let mut text = String::with_capacity(raw_fields.len());
    for (key, value) in fields(raw_fields) {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(key);
        text.push('=');
        text.push_str(value);
    }
    text
}

/// Event, message, then fields: a message after the fields is cut off at the right edge of the
/// screen.
fn push_summary(out: &mut String, event: &str, message: &str, fields: &str) {
    out.push_str(event);
    for part in [message, fields] {
        if !part.is_empty() {
            out.push_str("  ");
            out.push_str(part);
        }
    }
}

/// Time and level before the summary. Target, pid, source and thread go to JSON only.
fn human_line(timestamp: &str, level: Level, event: &str, message: &str, fields: &str) -> String {
    use std::fmt::Write as _;
    let mut out =
        String::with_capacity(timestamp.len() + event.len() + message.len() + fields.len() + 16);
    let _ = write!(out, "{} {:<5} ", timestamp, level.label());
    push_summary(&mut out, event, message, fields);
    out
}

/// Fields go under `fields`, where no field name can collide with the keys around them.
fn json_line(
    timestamp: &str,
    level: Level,
    event: &str,
    target: &str,
    (file, line): (&str, u32),
    raw_fields: &str,
    message: &str,
) -> String {
    use std::fmt::Write as _;
    let current = std::thread::current();
    let mut out = format!(
        "{{\"ts\":{},\"level\":\"{}\",\"event\":{},\"target\":{},\"pid\":{},\"thread\":{},\"source\":{},\"message\":{},\"fields\":{{",
        json::escape(timestamp),
        level.label(),
        json::escape(event),
        json::escape(target),
        std::process::id(),
        json::escape(current.name().unwrap_or("unnamed")),
        json::escape(&format!("{file}:{line}")),
        json::escape(message)
    );
    for (at, (key, value)) in fields(raw_fields).enumerate() {
        if at > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", json::escape(key), json::escape(value));
    }
    out.push_str("}}");
    out
}

/// Collectors match on this code, so it must stay stable for a module.
fn fallback_event_code(target: &str, level: Level) -> String {
    let mut event = String::with_capacity(target.len() + 8);
    for ch in target.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            event.push(ch.to_ascii_lowercase());
        } else if (ch == ':' || ch == '-' || ch == '.') && !event.ends_with('.') {
            event.push('.');
        }
    }
    while event.ends_with('.') {
        event.pop();
    }
    if event.is_empty() {
        event.push_str("onetdns");
    }
    event.push('.');
    event.push_str(level.label().to_ascii_lowercase().as_str());
    event
}

/// ISO 8601 UTC with milliseconds.
fn utc_timestamp() -> String {
    let now = crate::unix_now_ms();
    format!("{}.{:03}Z", DateTime(now / 1000), now % 1000)
}

/// `unix` seconds as ISO 8601 UTC, for a time read from a peer.
pub fn format_utc(unix: u64) -> String {
    format!("{}Z", DateTime(unix))
}

/// Unix seconds as a UTC date and time, without the zone.
struct DateTime(u64);

impl std::fmt::Display for DateTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (days, seconds) = (self.0 / 86_400, self.0 % 86_400);
        let (year, month, day) = civil_from_days(days);
        let (hour, minute, second) = (seconds / 3600, seconds % 3600 / 60, seconds % 60);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )
    }
}

/// Days since the Unix epoch to (year, month, day). Starting the year in March puts the leap
/// day last, so no branch is needed.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

/// Every log macro goes through this. The threshold check comes first, so a disabled level
/// does not even evaluate its arguments.
#[macro_export]
macro_rules! log_at {
    ($lvl:expr, $($rest:tt)+) => {{
        if $crate::log::enabled($lvl) {
            let mut __body = ::std::string::String::new();
            $crate::log_fields!(__body, $($rest)+);
            $crate::log::emit_with_context(
                $lvl,
                module_path!(),
                file!(),
                line!(),
                &__body,
            );
        }
    }};
}

/// `key = %value` uses Display, `key = ?value` Debug, and a bare name becomes its own key. The
/// last argument is the message.
#[macro_export]
macro_rules! log_fields {
    ($m:ident, $k:ident = %$v:expr, $($rest:tt)+) => {{
        use ::std::fmt::Write as _;
        let _ = write!($crate::log::Escaped(&mut $m), concat!(stringify!($k), "={}"), $v);
        $m.push($crate::log::FIELD_SEPARATOR);
        $crate::log_fields!($m, $($rest)+);
    }};
    ($m:ident, $k:ident = ?$v:expr, $($rest:tt)+) => {{
        use ::std::fmt::Write as _;
        let _ = write!($crate::log::Escaped(&mut $m), concat!(stringify!($k), "={:?}"), $v);
        $m.push($crate::log::FIELD_SEPARATOR);
        $crate::log_fields!($m, $($rest)+);
    }};
    ($m:ident, $k:ident = $v:expr, $($rest:tt)+) => {{
        use ::std::fmt::Write as _;
        let _ = write!($crate::log::Escaped(&mut $m), concat!(stringify!($k), "={}"), $v);
        $m.push($crate::log::FIELD_SEPARATOR);
        $crate::log_fields!($m, $($rest)+);
    }};
    ($m:ident, %$v:ident, $($rest:tt)+) => {{
        use ::std::fmt::Write as _;
        let _ = write!($crate::log::Escaped(&mut $m), concat!(stringify!($v), "={}"), $v);
        $m.push($crate::log::FIELD_SEPARATOR);
        $crate::log_fields!($m, $($rest)+);
    }};
    ($m:ident, $v:ident, $($rest:tt)+) => {{
        use ::std::fmt::Write as _;
        let _ = write!($crate::log::Escaped(&mut $m), concat!(stringify!($v), "={}"), $v);
        $m.push($crate::log::FIELD_SEPARATOR);
        $crate::log_fields!($m, $($rest)+);
    }};
    ($m:ident, $($msg:tt)+) => {{
        use ::std::fmt::Write as _;
        let _ = $m.write_char($crate::log::MESSAGE_SEPARATOR);
        let _ = write!($crate::log::Escaped(&mut $m), $($msg)+);
    }};
}

/// For events that need an operator.
#[macro_export]
macro_rules! error { ($($a:tt)+) => { $crate::log_at!($crate::log::Level::Error, $($a)+) }; }
#[macro_export]
macro_rules! warn  { ($($a:tt)+) => { $crate::log_at!($crate::log::Level::Warn,  $($a)+) }; }
/// The default level: never once per query.
#[macro_export]
macro_rules! info  { ($($a:tt)+) => { $crate::log_at!($crate::log::Level::Info,  $($a)+) }; }
#[macro_export]
macro_rules! debug { ($($a:tt)+) => { $crate::log_at!($crate::log::Level::Debug, $($a)+) }; }
/// Per-query diagnostics.
#[macro_export]
macro_rules! trace { ($($a:tt)+) => { $crate::log_at!($crate::log::Level::Trace, $($a)+) }; }

#[cfg(test)]
mod tests {
    use super::{
        civil_from_days, event_code, fallback_event_code, field_text, fields, format_utc,
        human_line, json_line, split_body, Level,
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
}
