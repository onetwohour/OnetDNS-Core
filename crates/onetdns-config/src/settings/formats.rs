//! Value formats several key groups share: DNS names, record types, DoH paths, times, and base64
//! secrets.

use super::load::ConfigError;
use crate::toml::Value;

/// The key a configured name is matched by once the chain is built: case and a trailing dot do
/// not count. None when not a valid name.
pub fn configured_name_key(raw: &str) -> Option<Vec<u8>> {
    onetdns_proto::Name::from_str(raw.trim())
        .ok()
        .map(|name| name.canonical_key())
}

pub(super) fn valid_qtype(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_uppercase().as_str(),
        "A" | "NS"
            | "CNAME"
            | "SOA"
            | "PTR"
            | "MX"
            | "TXT"
            | "AAAA"
            | "SRV"
            | "SVCB"
            | "HTTPS"
            | "ANY"
    ) || raw.trim().parse::<u16>().is_ok()
}

/// In a request line a space ends the path and `?` and `#` start the query and fragment, so a
/// path containing them matches no request.
pub(super) fn valid_doh_path(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'?' || b == b'#')
}

/// DDR and DNR advertise the DoH path in a URI template (RFC 9461), whose expansion copies only
/// these characters as they are, and the listener compares the path a request names byte for byte.
pub(super) fn advertisable_doh_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        at += match byte {
            b'%' if bytes
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)) =>
            {
                3
            }
            _ if byte.is_ascii_alphanumeric() || b"-._~!$&()*+,;=:@/".contains(&byte) => 1,
            _ => return false,
        };
    }
    true
}

/// What a client ID that fails `valid_client_id` should be.
pub(super) const TOKEN_IDENTITY_HINT: &str = "token: and the 64 hex digits of a SHA-256";

/// A client ID that starts with `token:` must be a whole token identity.
pub(super) fn valid_client_id(raw: &str) -> bool {
    let id = onetdns_core::canonical_client_id(raw);
    !id.starts_with(onetdns_core::token::TOKEN_PREFIX)
        || onetdns_core::token::is_token_identity(&id)
}

/// Accepts one trailing dot; labels up to 63 octets, the whole name up to 255.
pub(crate) fn valid_dns_name(raw: &str) -> bool {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Without the trailing dot, lowercased; `None` when not a valid name.
pub(super) fn normalized_dns_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    valid_dns_name(trimmed).then(|| trimmed.trim_end_matches('.').to_ascii_lowercase())
}

/// Minutes since midnight; `None` when out of range.
pub(super) fn parse_hhmm_checked(raw: &str) -> Option<u16> {
    let (hour, minute) = raw.split_once(':')?;
    let hour: u16 = hour.trim().parse().ok()?;
    let minute: u16 = minute.trim().parse().ok()?;
    (hour < 24 && minute < 60).then_some(hour * 60 + minute)
}

pub(super) fn validate_optional_time_pair(
    table: &Value,
    array: &str,
    index: usize,
) -> Result<(), ConfigError> {
    let start = table.get("start");
    let end = table.get("end");
    match (start, end) {
        (None, None) => Ok(()),
        (Some(start), Some(end)) => {
            let start = start.as_str().and_then(parse_hhmm_checked).ok_or_else(|| {
                ConfigError::Invalid(format!("{array}[{index}].start must be HH:MM"))
            })?;
            let end = end.as_str().and_then(parse_hhmm_checked).ok_or_else(|| {
                ConfigError::Invalid(format!("{array}[{index}].end must be HH:MM"))
            })?;
            if start == end {
                return Err(ConfigError::Invalid(format!(
                    "{array}[{index}] start and end must differ"
                )));
            }
            Ok(())
        }
        _ => Err(ConfigError::Invalid(format!(
            "{array}[{index}]: start and end must be set together"
        ))),
    }
}

/// Base64 decoding to at least `min_decoded` bytes.
pub(super) fn valid_base64_secret(raw: &str, min_decoded: usize) -> bool {
    let value = raw.trim();
    if value.is_empty() || value.len() % 4 != 0 {
        return false;
    }
    let mut padding = 0usize;
    for (index, byte) in value.bytes().enumerate() {
        let is_padding = byte == b'=';
        if is_padding {
            padding += 1;
            if index < value.len().saturating_sub(2) || padding > 2 {
                return false;
            }
        } else if padding != 0 || !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')) {
            return false;
        }
    }
    value.len() / 4 * 3 - padding >= min_decoded
}
