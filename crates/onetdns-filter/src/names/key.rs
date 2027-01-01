//! A dot or backslash inside a label is escaped, so names of other labels never share a key.

use onetdns_proto::labels::MAX_NAME_LEN;
use onetdns_proto::{Labels, Name};

/// Each octet of a name takes at most three bytes, as a replacement character does.
pub(crate) const KEY_MAX: usize = 3 * (MAX_NAME_LEN - 1);

#[derive(Default)]
pub struct NameKey {
    plain: Option<[u8; MAX_NAME_LEN]>,
    escaped: Option<[u8; KEY_MAX]>,
}

impl NameKey {
    pub(crate) fn normalize(&mut self, labels: Labels<'_>) -> Option<&str> {
        let plain = self.plain.insert([0; MAX_NAME_LEN]);
        match join(labels.as_wire(), plain) {
            Some(key) => Some(key),
            None => escape(labels, self.escaped.insert([0; KEY_MAX])),
        }
    }
}

fn join<'k>(wire: &[u8], key: &'k mut [u8]) -> Option<&'k str> {
    let Some((&first, text)) = wire.split_first() else {
        return Some("");
    };
    let key = key.get_mut(..text.len())?;
    let mut odd = false;
    for (key, &byte) in key.iter_mut().zip(text) {
        *key = byte.to_ascii_lowercase();
        odd |= !byte.is_ascii() | (byte == b'.') | (byte == b'\\');
    }
    if odd {
        return None;
    }
    let mut at = usize::from(first);
    while let Some(&len) = text.get(at) {
        key[at] = b'.';
        at += 1 + usize::from(len);
    }
    // SAFETY: a byte that is not ASCII is odd.
    Some(unsafe { std::str::from_utf8_unchecked(key) })
}

#[cold]
fn escape<'k>(labels: Labels<'_>, key: &'k mut [u8]) -> Option<&'k str> {
    let mut raw = [0; 2 * MAX_NAME_LEN];
    let mut len = 0;
    let mut push = |byte| {
        *raw.get_mut(len)? = byte;
        len += 1;
        Some(())
    };
    for label in labels {
        push(b'.')?;
        for &byte in label {
            if matches!(byte, b'.' | b'\\') {
                push(b'\\')?;
            }
            push(byte.to_ascii_lowercase())?;
        }
    }

    let mut end = 0;
    for chunk in raw.get(1..len)?.utf8_chunks() {
        let replacement = if chunk.invalid().is_empty() {
            ""
        } else {
            "\u{FFFD}"
        };
        for part in [chunk.valid(), replacement] {
            let start = end;
            end += part.len();
            key.get_mut(start..end)?.copy_from_slice(part.as_bytes());
        }
    }
    std::str::from_utf8(&key[..end]).ok()
}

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

pub(crate) fn separates(key: &[u8], at: usize) -> bool {
    key.get(at) == Some(&b'.')
        && key[..at].iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 0
}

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

pub(crate) fn suffixes(key: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(key);
    std::iter::from_fn(move || {
        let current = rest?;
        rest = first_separator(current).map(|dot| &current[dot + 1..]);
        Some(current)
    })
}

pub(crate) fn covers(name: &str, key: &str) -> bool {
    key.strip_suffix(name).is_some_and(|head| {
        head.is_empty() || (head.ends_with('.') && separates(head.as_bytes(), head.len() - 1))
    })
}

#[cfg(test)]
#[path = "../../tests/unit/names/key.rs"]
mod tests;
