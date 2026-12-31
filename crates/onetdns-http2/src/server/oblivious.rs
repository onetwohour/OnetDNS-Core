use super::target::path_of;
use super::{AppResponse, HttpReply, Media, STATUS_BAD_REQUEST};

pub const ODOH_MEDIA_TYPE: &str = "application/oblivious-dns-message";

pub const ODOH_CONFIGS_PATH: &str = "/.well-known/odohconfigs";

/// A type byte and two fields with 16-bit lengths.
pub const MAX_ODOH_MESSAGE: usize = 1 + 2 * (2 + u16::MAX as usize);

/// RFC 9540.
pub const OHTTP_GATEWAY_PATH: &str = "/.well-known/ohttp-gateway";
pub const OHTTP_REQUEST_MEDIA_TYPE: &str = "message/ohttp-req";
pub const OHTTP_RESPONSE_MEDIA_TYPE: &str = "message/ohttp-res";
pub const OHTTP_KEYS_MEDIA_TYPE: &str = "application/ohttp-keys";

#[derive(Debug, PartialEq, Eq)]
pub enum Oblivious<'a> {
    OdohConfigs,
    OhttpKeys,
    Odoh(&'a [u8]),
    OdohProxied {
        host: String,
        path: String,
        message: &'a [u8],
    },
    Ohttp(&'a [u8]),
    OhttpRelayed {
        path: &'a [u8],
        message: &'a [u8],
    },
}

type Found<'a> = Result<Oblivious<'a>, AppResponse<'static>>;

/// None for a DoH request.
pub(super) fn oblivious<'a>(
    target: &'a [u8],
    media: Option<Media>,
    message: &'a [u8],
    doh_path: &str,
) -> Option<Found<'a>> {
    let path = path_of(target);
    let at_gateway = path == OHTTP_GATEWAY_PATH.as_bytes();
    Some(match media {
        None if path == ODOH_CONFIGS_PATH.as_bytes() => Ok(Oblivious::OdohConfigs),
        None if at_gateway => Ok(Oblivious::OhttpKeys),
        None | Some(Media::Dns | Media::Other) => return None,
        // Segments after the DoH path name a client, which means nothing behind a proxy.
        Some(Media::Oblivious) if path != doh_path.as_bytes() => Err(AppResponse::Status("404")),
        Some(_) if message.is_empty() => Err(AppResponse::Status(STATUS_BAD_REQUEST)),
        Some(Media::Oblivious) => match proxy_target(target) {
            Ok(None) => Ok(Oblivious::Odoh(message)),
            Ok(Some((host, path))) => Ok(Oblivious::OdohProxied {
                host,
                path,
                message,
            }),
            Err(()) => Err(AppResponse::Http(HttpReply::proxy_error(
                STATUS_BAD_REQUEST,
                "http_request_error",
            ))),
        },
        Some(Media::OhttpRequest) if at_gateway => Ok(Oblivious::Ohttp(message)),
        Some(Media::OhttpRequest) => Ok(Oblivious::OhttpRelayed { path, message }),
    })
}

fn proxy_target(target: &[u8]) -> Result<Option<(String, String)>, ()> {
    let Some(query) = target.splitn(2, |&b| b == b'?').nth(1) else {
        return Ok(None);
    };
    let mut host = None;
    let mut target_path = None;
    for pair in query.split(|&b| b == b'&') {
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(index) => (&pair[..index], &pair[index + 1..]),
            None => (pair, &[][..]),
        };
        let slot = match name {
            b"targethost" => &mut host,
            b"targetpath" => &mut target_path,
            _ => continue,
        };
        if slot.replace(percent_decode(value)?).is_some() {
            return Err(());
        }
    }
    match (host, target_path) {
        (None, None) => Ok(None),
        (Some(host), Some(path)) if !host.is_empty() && path.starts_with('/') => {
            Ok(Some((host, path)))
        }
        _ => Err(()),
    }
}

fn percent_decode(raw: &[u8]) -> Result<String, ()> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let [high, low, ..] = *tail else {
                return Err(());
            };
            let digit = |c: u8| (c as char).to_digit(16).ok_or(());
            out.push((digit(high)? * 16 + digit(low)?) as u8);
            rest = &tail[2..];
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    if !out.iter().all(|byte| byte.is_ascii_graphic()) {
        return Err(());
    }
    String::from_utf8(out).map_err(|_| ())
}

#[cfg(test)]
#[path = "../../tests/unit/server/oblivious.rs"]
mod tests;
