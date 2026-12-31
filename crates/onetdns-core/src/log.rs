//! The `event=` codes are a contract that alerts match on; messages may change.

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

/// Never printed.
pub const MESSAGE_SEPARATOR: char = '\u{1}';

/// Never printed.
pub const FIELD_SEPARATOR: char = '\u{2}';

/// Names from outside could otherwise forge lines or reach the terminal.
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

static THRESHOLD: AtomicU8 = AtomicU8::new(Level::Info as u8);

static DEFAULT: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// 0 for one human-readable line, 1 for JSON Lines.
static FORMAT: AtomicU8 = AtomicU8::new(0);

pub struct Record<'a> {
    pub level: Level,
    pub timestamp: &'a str,
    pub event: &'a str,
    pub message: &'a str,
    pub fields: &'a str,
}

pub type Sink = Box<dyn Fn(&Record<'_>) + Send + Sync>;

static SINK: RwLock<Option<Sink>> = RwLock::new(None);

/// The sink must not log.
pub fn set_sink(sink: Option<Sink>) {
    *SINK.write().unwrap_or_else(PoisonError::into_inner) = sink;
}

pub fn json_format() -> bool {
    FORMAT.load(Ordering::Relaxed) == 1
}

static SYSTEM: OnceLock<SystemLog> = OnceLock::new();

/// Unknown values fall back to the defaults, so a typo does not stop startup.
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

/// Ignores an unknown level: someone may be reading the log meanwhile.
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

#[inline]
pub fn enabled(level: Level) -> bool {
    (level as u8) <= THRESHOLD.load(Ordering::Relaxed)
}

/// At powers of two, so a flood of requests cannot flood the log.
pub fn sampled(counter: &AtomicU64) -> Option<u64> {
    let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
    count.is_power_of_two().then_some(count)
}

/// One write a line, or lines of processes that share the pipe would interleave.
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

fn split_body(body: &str) -> (&str, &str) {
    match body.find(MESSAGE_SEPARATOR) {
        Some(at) => (
            &body[..at],
            body[at + MESSAGE_SEPARATOR.len_utf8()..].trim(),
        ),
        None => ("", body.trim()),
    }
}

fn event_code(raw_fields: &str) -> Option<&str> {
    raw_fields
        .split(FIELD_SEPARATOR)
        .find_map(|field| field.strip_prefix("event="))
        .filter(|value| !value.is_empty())
}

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

/// A message after the fields is cut off at the right edge of the screen.
fn push_summary(out: &mut String, event: &str, message: &str, fields: &str) {
    out.push_str(event);
    for part in [message, fields] {
        if !part.is_empty() {
            out.push_str("  ");
            out.push_str(part);
        }
    }
}

fn human_line(timestamp: &str, level: Level, event: &str, message: &str, fields: &str) -> String {
    use std::fmt::Write as _;
    let mut out =
        String::with_capacity(timestamp.len() + event.len() + message.len() + fields.len() + 16);
    let _ = write!(out, "{} {:<5} ", timestamp, level.label());
    push_summary(&mut out, event, message, fields);
    out
}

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

fn utc_timestamp() -> String {
    let now = crate::unix_now_ms();
    format!("{}.{:03}Z", DateTime(now / 1000), now % 1000)
}

pub fn format_utc(unix: u64) -> String {
    format!("{}Z", DateTime(unix))
}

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

/// The year starts in March, so the leap day is last.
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

/// The threshold comes first, so a disabled level does not evaluate its arguments.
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

/// `key = %value` is Display, `key = ?value` Debug. The message goes last.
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
#[path = "../tests/unit/log.rs"]
mod tests;
