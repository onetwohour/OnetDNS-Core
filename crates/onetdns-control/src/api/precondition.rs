//! Conditional changes: a change that carries `If-Match` runs only while the saved config file still
//! has a tag it names (RFC 9110).

use super::auth::credential_fingerprint;

/// The `ETag` of the config file text. It is keyed, so it gives away nothing of the secrets in the
/// file, and the key carries over to the process taking over, so the tag does too.
pub fn config_etag(text: &str) -> String {
    credential_fingerprint("config", &[text])
}

/// An `If-Match` field.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum IfMatch {
    /// `*`: any saved file.
    Any,
    /// The strong tags listed. A weak tag never matches in this comparison, so it is left out.
    Tags(Vec<String>),
}

impl IfMatch {
    /// `None` when the field is malformed.
    pub(super) fn parse(field: &str) -> Option<Self> {
        let separators = [' ', '\t', ','];
        if field.trim_matches(separators) == "*" {
            return Some(Self::Any);
        }
        let mut tags = Vec::new();
        let mut rest = field.trim_start_matches(separators);
        while !rest.is_empty() {
            let (weak, quoted) = match rest.strip_prefix("W/") {
                Some(quoted) => (true, quoted),
                None => (false, rest),
            };
            let (tag, after) = quoted.strip_prefix('"')?.split_once('"')?;
            if !after.is_empty() && !after.starts_with(separators) {
                return None;
            }
            if !weak {
                tags.push(tag.to_string());
            }
            rest = after.trim_start_matches(separators);
        }
        Some(Self::Tags(tags))
    }

    /// Whether the saved file, tagged `current`, meets the condition. `None` is no readable file.
    pub(super) fn holds(&self, current: Option<&str>) -> bool {
        match (self, current) {
            (_, None) => false,
            (Self::Any, Some(_)) => true,
            (Self::Tags(tags), Some(current)) => tags.iter().any(|tag| tag == current),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/precondition.rs"]
mod tests;
