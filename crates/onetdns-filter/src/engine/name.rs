//! Normalized names, and suffix matches at label boundaries.
//!
//! A normalized name is its labels lowercased and joined by dots, with a dot or backslash inside a
//! label escaped by a backslash: names of different labels never share one.

use onetdns_proto::name::MAX_NAME_LEN;
use onetdns_proto::{Labels, Name};

/// A normalized name on the stack, so normalizing never allocates.
pub struct NameKey([u8; KEY_MAX]);

/// A name has at most `MAX_NAME_LEN - 1` label and length octets, and each becomes at most three
/// bytes: an escaped octet, a replacement character for one that is not UTF-8, or a label's dot.
const KEY_MAX: usize = 3 * (MAX_NAME_LEN - 1);

impl Default for NameKey {
    fn default() -> Self {
        Self([0; KEY_MAX])
    }
}

impl NameKey {
    /// Normalizes `labels` into this key. Bytes that are not UTF-8 become replacement characters,
    /// as `String::from_utf8_lossy` has them.
    pub(super) fn normalize(&mut self, labels: Labels<'_>) -> Option<&str> {
        let mut len = 0;
        for label in labels {
            if len != 0 {
                self.push(&mut len, b'.')?;
            }
            for &b in label {
                if b == b'.' || b == b'\\' {
                    self.push(&mut len, b'\\')?;
                }
                self.push(&mut len, b.to_ascii_lowercase())?;
            }
        }
        if std::str::from_utf8(&self.0[..len]).is_err() {
            len = self.replace_invalid(len)?;
        }
        std::str::from_utf8(&self.0[..len]).ok()
    }

    fn push(&mut self, len: &mut usize, byte: u8) -> Option<()> {
        *self.0.get_mut(*len)? = byte;
        *len += 1;
        Some(())
    }

    /// Replaces what is not UTF-8 in the first `len` bytes; before that, each octet takes at most
    /// two of them.
    #[cold]
    fn replace_invalid(&mut self, len: usize) -> Option<usize> {
        let mut raw = [0; 2 * (MAX_NAME_LEN - 1)];
        let raw = raw.get_mut(..len)?;
        raw.copy_from_slice(&self.0[..len]);
        let mut len = 0;
        for chunk in raw.utf8_chunks() {
            let replacement = if chunk.invalid().is_empty() {
                ""
            } else {
                "\u{FFFD}"
            };
            for part in [chunk.valid(), replacement] {
                let end = len + part.len();
                self.0.get_mut(len..end)?.copy_from_slice(part.as_bytes());
                len = end;
            }
        }
        Some(len)
    }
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
            if let Some(key) = NameKey::default().normalize(name.labels()) {
                return key.to_string();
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

    fn key(name: &Name) -> Option<String> {
        NameKey::default()
            .normalize(name.labels())
            .map(str::to_string)
    }

    #[test]
    /// A label holding a dot is one label: joined plainly, a.b+example and a+b+example would be
    /// one name to every rule.
    fn a_dot_inside_a_label_keeps_its_label() {
        let of = |name: &str| key(&Name::from_str(name).unwrap()).unwrap();
        assert_eq!(of("A\\.B.Example."), "a\\.b.example");
        assert_eq!(of("a.b.example"), "a.b.example");
        assert_eq!(of("a\\\\.b"), "a\\\\.b");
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
    /// The longest names of each kind fit the key: escaped octets take two bytes, and octets that
    /// are not UTF-8 take three.
    fn the_longest_names_fit() {
        let longest = |octet: &str| {
            let label = |len| octet.repeat(len);
            let text = format!("{0}.{0}.{0}.{1}", label(63), label(61));
            let name = Name::from_str(&text).unwrap();
            assert_eq!(name.as_uncompressed_wire().len(), MAX_NAME_LEN);
            key(&name).unwrap()
        };
        assert_eq!(longest("\\.").len(), 2 * 250 + 3);
        let replaced = longest("\\255");
        assert_eq!(replaced.len(), 3 * 250 + 3);
        assert_eq!(
            replaced.split('.').next(),
            Some("\u{FFFD}".repeat(63).as_str())
        );
    }

    #[test]
    /// What is not UTF-8 is replaced as `String::from_utf8_lossy` replaces it, so a rule and a
    /// query for the same name meet on the same key.
    fn bytes_that_are_not_utf8_are_replaced_as_lossy_conversion_does() {
        for wire in [
            &b"\x03a\xffb\x07example\x00"[..],
            b"\x02\xc3\xa9\x01\xc3\x00",
            b"\x04\xe2\x82\xac\x2e\x03\xf0\x9f\x98\x00",
            b"\x03A\x80B\x00",
        ] {
            let name = Name::from_uncompressed_wire(wire).unwrap();
            let mut joined = Vec::new();
            for label in name.labels() {
                if !joined.is_empty() {
                    joined.push(b'.');
                }
                for &b in label {
                    if b == b'.' || b == b'\\' {
                        joined.push(b'\\');
                    }
                    joined.push(b.to_ascii_lowercase());
                }
            }
            assert_eq!(
                key(&name).unwrap(),
                String::from_utf8_lossy(&joined),
                "{wire:?}"
            );
        }
    }
}
