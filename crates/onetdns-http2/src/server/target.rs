//! The request target of a DoH query (RFC 8484): the configured path with the client ID
//! after it, and the `dns` parameter of a GET.

/// Length cap of the client ID taken from the path.
const MAX_CLIENT_ID: usize = 256;

/// Matches the configured DoH path and extracts the client ID after it. `None` when the path does
/// not match; `Some(None)` when it matches without an ID. `/` matches too, for clients given only
/// the server's host name.
pub fn match_doh_path(path_only: &[u8], expected: &str) -> Option<Option<String>> {
    if path_only == expected.as_bytes() || path_only == b"/" {
        return Some(None);
    }
    let mut prefix = expected.as_bytes().to_vec();
    prefix.push(b'/');
    let rest = path_only.strip_prefix(prefix.as_slice())?;

    let segment = rest.split(|&b| b == b'/').next().unwrap_or(b"");
    if segment.is_empty() || segment.len() > MAX_CLIENT_ID {
        return None;
    }
    Some(Some(std::str::from_utf8(segment).ok()?.to_string()))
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
    let mut out = Vec::new();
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
mod tests {
    use super::*;
    use crate::server::testing::base64url_encode;

    #[test]
    fn doh_path_extracts_client_id() {
        assert_eq!(match_doh_path(b"/dns-query", "/dns-query"), Some(None));
        assert_eq!(match_doh_path(b"/", "/dns-query"), Some(None));
        assert_eq!(
            match_doh_path(b"/dns-query/kids-tablet", "/dns-query"),
            Some(Some("kids-tablet".to_string()))
        );

        assert_eq!(
            match_doh_path(b"/dns-query/laptop/extra", "/dns-query"),
            Some(Some("laptop".to_string()))
        );

        assert_eq!(match_doh_path(b"/other", "/dns-query"), None);
        assert_eq!(match_doh_path(b"/dns-querX/x", "/dns-query"), None);

        assert_eq!(match_doh_path(b"/dns-query/", "/dns-query"), None);
    }

    #[test]
    fn base64url_roundtrip() {
        let data = vec![0u8, 1, 2, 250, 255, 128, 64];
        let enc = base64url_encode(&data);
        assert_eq!(base64url_decode(enc.as_bytes()).unwrap(), data);
        assert_eq!(base64url_decode(b"YWJj").unwrap(), b"abc");
        assert_eq!(base64url_decode(b"YQ").unwrap(), b"a");
        assert_eq!(base64url_decode(b"-_8").unwrap(), [0xfb, 0xff]);
        assert!(base64url_decode(b"YQ==").is_none());
        assert!(base64url_decode(b"A").is_none());
        assert!(base64url_decode(b"YR").is_none());
    }
}
