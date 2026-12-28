//! Normalized names, and suffix matches at label boundaries.
//!
//! A normalized name is its labels lowercased and joined by dots, with a dot or backslash inside a
//! label escaped by a backslash: names of different labels never share one.

use std::borrow::Cow;

use onetdns_proto::Name;

/// A wire name is at most 255 octets, and escaping at most doubles each.
pub(super) const MAX_NAME: usize = 2 * 255;

/// Into a stack buffer, so only a name that is not UTF-8 allocates.
pub(super) fn normalize_into<'a>(name: &Name, buf: &'a mut [u8; MAX_NAME]) -> Option<Cow<'a, str>> {
    let mut len = 0usize;
    for label in name.labels() {
        if len != 0 {
            push(buf, &mut len, b'.')?;
        }
        for &b in label {
            if b == b'.' || b == b'\\' {
                push(buf, &mut len, b'\\')?;
            }
            push(buf, &mut len, b.to_ascii_lowercase())?;
        }
    }
    Some(String::from_utf8_lossy(&buf[..len]))
}

fn push(buf: &mut [u8], len: &mut usize, byte: u8) -> Option<()> {
    *buf.get_mut(*len)? = byte;
    *len += 1;
    Some(())
}

pub fn normalize_name(name: &Name) -> String {
    name.to_ascii_lower()
}

/// Lowercases and drops the trailing dot. A name written with escapes takes the key a query for it
/// gets.
pub fn normalize_str(domain: &str) -> String {
    let mut s = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.starts_with("*.") {
        s = s[2..].to_string();
    }
    if s.contains('\\') {
        let raw = domain.trim();
        let raw = raw.strip_prefix("*.").unwrap_or(raw);
        if let Ok(name) = Name::from_str(raw) {
            let mut buf = [0u8; MAX_NAME];
            if let Some(key) = normalize_into(&name, &mut buf) {
                return key.into_owned();
            }
        }
    }
    s
}

/// Whether the dot at `at` ends a label rather than standing escaped inside one.
pub(crate) fn separates(key: &[u8], at: usize) -> bool {
    key.get(at) == Some(&b'.')
        && key[..at].iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 0
}

/// Where the first label of the normalized `key` ends.
fn first_separator(key: &str) -> Option<usize> {
    let bytes = key.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'.' => return Some(at),
            _ => at += 1,
        }
    }
    None
}

/// The normalized `key`, then each parent of it, nearest first.
pub(super) fn suffixes(key: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(key);
    std::iter::from_fn(move || {
        let current = rest?;
        rest = first_separator(current).map(|dot| &current[dot + 1..]);
        Some(current)
    })
}

/// Whether the normalized `name` is `key` or a parent of it.
pub(super) fn covers(name: &str, key: &str) -> bool {
    key.strip_suffix(name).is_some_and(|head| {
        head.is_empty() || (head.ends_with('.') && separates(head.as_bytes(), head.len() - 1))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A label holding a dot is one label: joined plainly, a.b+example and a+b+example would be
    /// one name to every rule.
    fn a_dot_inside_a_label_keeps_its_label() {
        let key = |name: &str| {
            let mut buf = [0u8; MAX_NAME];
            normalize_into(&Name::from_str(name).unwrap(), &mut buf)
                .unwrap()
                .into_owned()
        };
        assert_eq!(key("A\\.B.Example."), "a\\.b.example");
        assert_eq!(key("a.b.example"), "a.b.example");
        assert_eq!(key("a\\\\.b"), "a\\\\.b");
        assert_eq!(normalize_str("A\\046B.example."), "a\\.b.example");
        assert_eq!(normalize_str("*.Ads.Example."), "ads.example");

        assert_eq!(
            suffixes("a\\.b.example").collect::<Vec<_>>(),
            ["a\\.b.example", "example"]
        );
        assert_eq!(
            suffixes("a\\\\.b.example").collect::<Vec<_>>(),
            ["a\\\\.b.example", "b.example", "example"]
        );
        assert!(!covers("b.example", "a\\.b.example"));
        assert!(covers("b.example", "a\\\\.b.example"));
        assert!(covers("example", "a\\.b.example"));
    }

    #[test]
    fn the_longest_escaped_name_fits() {
        let label = |len| "\\.".repeat(len);
        let text = format!("{0}.{0}.{0}.{1}", label(63), label(61));
        let name = Name::from_str(&text).unwrap();
        assert_eq!(name.as_uncompressed_wire().len(), 255);
        let mut buf = [0u8; MAX_NAME];
        assert!(normalize_into(&name, &mut buf).is_some());
    }
}
