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

pub fn get_dns_param<'q>(path: &[u8], into: &'q mut Vec<u8>) -> Option<&'q [u8]> {
    let q = path.split(|&b| b == b'?').nth(1)?;
    let value = q
        .split(|&b| b == b'&')
        .find_map(|kv| kv.strip_prefix(b"dns="))?;
    into.clear();
    onetdns_core::read_base64url(value, into)?;
    Some(into.as_slice()).filter(|query| !query.is_empty())
}

#[cfg(test)]
#[path = "../../tests/unit/server/target.rs"]
mod tests;
