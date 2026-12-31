use super::load::ConfigError;
use crate::toml::Value;

pub fn configured_name_key(raw: &str) -> Option<Vec<u8>> {
    onetdns_proto::Name::from_str(raw.trim())
        .ok()
        .map(|name| name.canonical_key())
}

pub fn configured_suffix(raw: &str) -> Option<onetdns_proto::Name> {
    let name = Some(raw.trim()).filter(|name| !name.is_empty())?;
    onetdns_proto::Name::from_str(name.trim_start_matches('.')).ok()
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

/// In a request line these end the path.
pub(super) fn valid_doh_path(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'?' || b == b'#')
}

/// RFC 9461: a URI template copies only these characters as they are.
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

pub(super) const TOKEN_IDENTITY_HINT: &str = "token: and the 64 hex digits of a SHA-256";

pub(super) fn valid_client_id(raw: &str) -> bool {
    let id = onetdns_core::canonical_client_id(raw);
    !id.starts_with(onetdns_core::token::TOKEN_PREFIX)
        || onetdns_core::token::is_token_identity(&id)
}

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

pub(super) fn normalized_dns_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    valid_dns_name(trimmed).then(|| trimmed.trim_end_matches('.').to_ascii_lowercase())
}

pub fn parse_hhmm(raw: &str) -> Option<u16> {
    let (hour, minute) = raw.split_once(':')?;
    let hour: u16 = hour.trim().parse().ok()?;
    let minute: u16 = minute.trim().parse().ok()?;
    (hour < 24 && minute < 60).then(|| hour * 60 + minute)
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
            let start = start.as_str().and_then(parse_hhmm).ok_or_else(|| {
                ConfigError::Invalid(format!("{array}[{index}].start must be HH:MM"))
            })?;
            let end = end.as_str().and_then(parse_hhmm).ok_or_else(|| {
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
