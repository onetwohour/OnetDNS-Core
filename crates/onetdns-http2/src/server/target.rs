//! The request target of a DoH query (RFC 8484): the configured path with a client's token
//! after it, and the `dns` parameter of a GET.

pub(super) fn path_of(target: &[u8]) -> &[u8] {
    target.split(|&b| b == b'?').next().unwrap_or(b"")
}

/// Matches the path of `target` with the configured DoH path and takes the token after it. `None`
/// when it does not match; `Some(None)` when it matches without a token. `/` matches too, for
/// clients given only the server's host name.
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

/// Decoded value of the `dns` query parameter; DoH3 reads GET requests through it too.
pub fn get_dns_param(path: &[u8]) -> Option<Vec<u8>> {
    let q = path.split(|&b| b == b'?').nth(1)?;
    for kv in q.split(|&b| b == b'&') {
        if let Some(v) = kv.strip_prefix(b"dns=") {
            return base64url_decode(v);
        }
    }
    None
}

/// Unpadded only; characters outside the alphabet are rejected.
fn base64url_decode(input: &[u8]) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    if input.is_empty() || input.len() % 4 == 1 || input.contains(&b'=') {
        return None;
    }
    // Each character carries six bits.
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in input {
        let v = val(c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits).wrapping_sub(1);
        }
    }
    (acc == 0).then_some(out)
}

#[cfg(test)]
#[path = "../../tests/unit/server/target.rs"]
mod tests;
