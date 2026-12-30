//! Traces each step of the walk to standard error when ONETDNS_RECURSE_TRACE is set.

/// Reads the environment variable once.
pub(crate) fn recurse_trace_enabled() -> bool {
    static E: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *E.get_or_init(|| std::env::var_os("ONETDNS_RECURSE_TRACE").is_some())
}

/// Trace lines carry names from remote servers, so control characters are escaped.
pub(crate) fn escaped_trace(args: std::fmt::Arguments<'_>) -> String {
    let mut line = String::new();
    let _ = std::fmt::Write::write_fmt(&mut onetdns_core::log::Escaped(&mut line), args);
    line
}

macro_rules! rtrace {
    ($($arg:tt)*) => {
        if $crate::trace::recurse_trace_enabled() {
            eprintln!("[recurse] {}", $crate::trace::escaped_trace(format_args!($($arg)*)));
        }
    };
}
pub(crate) use rtrace;

#[cfg(test)]
#[path = "../tests/unit/trace.rs"]
mod tests;
