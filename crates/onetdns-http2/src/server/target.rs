pub(super) fn path_of(target: &[u8]) -> &[u8] {
    target.split(|&b| b == b'?').next().unwrap_or(b"")
}

/// `/` matches too, for clients given only the server's host name.
pub fn match_doh_path<'t>(target: &'t [u8], expected: &str) -> Option<Option<&'t str>> {
    let path = path_of(target);
    if path == expected.as_bytes() || path == b"/" {
        return Some(None);
    }
    let rest = path.strip_prefix(expected.as_bytes())?.strip_prefix(b"/")?;
    let segment = rest.split(|&b| b == b'/').next().unwrap_or(b"");
    if segment.is_empty() {
        return None;
    }
    Some(Some(std::str::from_utf8(segment).ok()?))
}

pub fn get_dns_param(path: &[u8]) -> Option<Vec<u8>> {
    let q = path.split(|&b| b == b'?').nth(1)?;
    for kv in q.split(|&b| b == b'&') {
        if let Some(v) = kv.strip_prefix(b"dns=") {
            return onetdns_core::from_base64url(v).filter(|query| !query.is_empty());
        }
    }
    None
}

#[cfg(test)]
#[path = "../../tests/unit/server/target.rs"]
mod tests;
