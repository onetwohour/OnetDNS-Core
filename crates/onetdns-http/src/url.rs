//! URL parsing and redirect resolution.

use super::HttpError;

#[derive(Clone, Copy)]
pub(super) enum Scheme {
    Http,
    Https,
}

pub(super) struct Url {
    pub(super) scheme: Scheme,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path: String,
}

/// Strict about ports and brackets: accepting an ambiguous form could connect somewhere
/// other than intended.
pub(super) fn parse_url(s: &str) -> Result<Url, HttpError> {
    if s.is_empty()
        || s.chars()
            .any(|ch| ch.is_ascii_whitespace() || ch.is_control())
    {
        return Err(HttpError::Url(
            "URL contains spaces or control characters".to_string(),
        ));
    }
    let (scheme, rest) = if let Some(r) = s.strip_prefix("http://") {
        (Scheme::Http, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (Scheme::Https, r)
    } else {
        return Err(HttpError::Url(format!("URL has no scheme: {s}")));
    };

    let split = rest
        .char_indices()
        .find(|(_, ch)| matches!(ch, '/' | '?' | '#'))
        .map(|(index, _)| index);
    let (authority, suffix) = match split {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(HttpError::Url(format!("Invalid authority: {s}")));
    }
    let path_without_fragment = suffix.split('#').next().unwrap_or("");
    let path = if path_without_fragment.is_empty() {
        "/".to_string()
    } else if path_without_fragment.starts_with('?') {
        format!("/{path_without_fragment}")
    } else {
        path_without_fragment.to_string()
    };
    let default_port = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| HttpError::Url(format!("Malformed IPv6 brackets: {authority}")))?;
        let host = &bracketed[..close];
        let tail = &bracketed[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')
                .ok_or_else(|| HttpError::Url(format!("Invalid IPv6 authority: {authority}")))?
                .parse::<u16>()
                .map_err(|_| HttpError::Url(format!("Invalid port: {authority}")))?
        };
        (host.to_string(), port)
    } else if authority.matches(':').count() == 1 {
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| HttpError::Url(format!("Invalid authority: {authority}")))?;
        if host.is_empty() {
            return Err(HttpError::Url(format!("URL has no host: {authority}")));
        }
        let port = port
            .parse::<u16>()
            .map_err(|_| HttpError::Url(format!("Invalid port: {authority}")))?;
        (host.to_string(), port)
    } else if authority.contains(':') {
        return Err(HttpError::Url(format!(
            "IPv6 addresses need brackets: {authority}"
        )));
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || !host.is_ascii() || port == 0 {
        return Err(HttpError::Url(format!("Invalid host or port: {authority}")));
    }
    Ok(Url {
        scheme,
        host,
        port,
        path,
    })
}

/// Omits the port when it is the scheme's default.
pub(super) fn host_header(url: &Url) -> String {
    let default = matches!(url.scheme, Scheme::Http if url.port == 80)
        || matches!(url.scheme, Scheme::Https if url.port == 443);
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    if default {
        host
    } else {
        format!("{host}:{}", url.port)
    }
}

pub(super) fn same_origin(left: &Url, right: &Url) -> bool {
    matches!(
        (&left.scheme, &right.scheme),
        (Scheme::Http, Scheme::Http) | (Scheme::Https, Scheme::Https)
    ) && left.host.eq_ignore_ascii_case(&right.host)
        && left.port == right.port
}

pub(super) fn resolve_redirect(current: &str, location: &str) -> Result<String, HttpError> {
    let location = location.trim();
    if location.is_empty() {
        return Err(HttpError::Protocol("Location header is empty".into()));
    }
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    let cur = parse_url(current)?;
    let scheme = match cur.scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };

    if location.starts_with("//") {
        return Ok(format!("{scheme}:{location}"));
    }
    let host = host_header(&cur);
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{host}{}", normalize_path(location)));
    }
    let base_path = cur.path.split(['?', '#']).next().unwrap_or("/");
    if let Some(rest) = location.strip_prefix('?') {
        let _ = rest;
        return Ok(format!("{scheme}://{host}{base_path}{location}"));
    }
    let dir = match base_path.rfind('/') {
        Some(i) => &base_path[..=i],
        None => "/",
    };
    let merged = format!("{dir}{location}");
    Ok(format!("{scheme}://{host}{}", normalize_path(&merged)))
}

/// Removes `.` and `..` segments.
fn normalize_path(path: &str) -> String {
    let (path_part, suffix) = match path.find(['?', '#']) {
        Some(i) => (&path[..i], &path[i..]),
        None => (path, ""),
    };
    let trailing_slash = path_part.ends_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in path_part.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut result = String::from("/");
    result.push_str(&out.join("/"));
    if trailing_slash && !out.is_empty() {
        result.push('/');
    }
    result.push_str(suffix);
    result
}

#[cfg(test)]
#[path = "../tests/unit/url.rs"]
mod tests;
