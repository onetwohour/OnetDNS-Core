//! Normalized names, and suffix matches at label boundaries.

use std::borrow::Cow;

use onetdns_proto::Name;

pub(super) const MAX_NAME: usize = 256;

/// Into a stack buffer, so only a name that is not UTF-8 allocates.
pub(super) fn normalize_into<'a>(name: &Name, buf: &'a mut [u8; MAX_NAME]) -> Option<Cow<'a, str>> {
    let mut len = 0usize;
    for label in name.labels() {
        if len != 0 {
            if len >= buf.len() {
                return None;
            }
            buf[len] = b'.';
            len += 1;
        }
        for &b in label {
            if len >= buf.len() {
                return None;
            }
            buf[len] = b.to_ascii_lowercase();
            len += 1;
        }
    }
    Some(String::from_utf8_lossy(&buf[..len]))
}

pub fn normalize_name(name: &Name) -> String {
    name.to_ascii_lower()
}

/// Lowercases and drops the trailing dot.
pub fn normalize_str(domain: &str) -> String {
    let mut s = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.starts_with("*.") {
        s = s[2..].to_string();
    }
    s
}

/// The normalized `key`, then each parent of it, nearest first.
pub(super) fn suffixes(key: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(key);
    std::iter::from_fn(move || {
        let current = rest?;
        rest = current.find('.').map(|dot| &current[dot + 1..]);
        Some(current)
    })
}

/// Whether the normalized `name` is `key` or a parent of it.
pub(super) fn covers(name: &str, key: &str) -> bool {
    key.strip_suffix(name)
        .is_some_and(|head| head.is_empty() || head.ends_with('.'))
}
