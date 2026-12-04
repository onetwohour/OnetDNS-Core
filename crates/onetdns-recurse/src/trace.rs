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
mod tests {
    use super::*;
    use onetdns_proto::Name;

    #[test]
    fn trace_lines_escape_control_characters_from_remote_names() {
        let remote =
            Name::from_labels(vec![b"a\nforged\x1b[2J".to_vec(), b"test".to_vec()]).unwrap();
        let line = escaped_trace(format_args!("name={remote}"));
        assert_eq!(line, "name=a\\x0aforged\\x1b[2J.test.");
    }
}
