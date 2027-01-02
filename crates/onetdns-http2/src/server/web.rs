use std::borrow::Cow;
use std::sync::Arc;

use onetdns_core::from_decimal;
use onetdns_core::memory::{Body, Budget};

use super::oblivious::{ODOH_CONFIGS_PATH, OHTTP_GATEWAY_PATH};
use super::target::{get_dns_param, match_doh_path, path_of};
use super::{find_sub, AppResponse, HttpReply, STATUS_BAD_GATEWAY};
use crate::line::{Kind, Line, Method};
use crate::media::Media;
use crate::{scratch, Fields};

pub trait Web {
    fn admit(
        &self,
        headers: &Fields,
        connections: &Arc<Budget>,
    ) -> Result<Box<dyn WebRequest>, AppResponse<'static>>;
}

pub trait WebRequest: Send {
    fn paid(&self) -> usize;

    fn take(&mut self, more: &[u8]) -> Result<(), AppResponse<'static>>;

    fn answer(self: Box<Self>) -> AppResponse<'static>;
}

/// `/` is the web server's too, so only a DoH request there is DNS.
pub(super) fn serves_dns(
    method: Method,
    target: &[u8],
    media: Option<Media>,
    doh_path: &str,
    relays: impl Fn(&[u8]) -> bool,
) -> bool {
    let path_only = path_of(target);
    if path_only == b"/" {
        return match method {
            Method::Get => scratch::lend(|query| get_dns_param(target, query).is_some()),
            Method::Post => media == Some(Media::Dns),
            Method::Other => false,
        };
    }
    path_only == ODOH_CONFIGS_PATH.as_bytes()
        || path_only == OHTTP_GATEWAY_PATH.as_bytes()
        || relays(path_only)
        || match_doh_path(target, doh_path).is_some()
}

pub(super) fn relayed(response: &[u8]) -> AppResponse<'_> {
    web_reply(response).map_or(AppResponse::Status(STATUS_BAD_GATEWAY), AppResponse::Http)
}

/// None for a 1xx.
pub(super) fn web_reply(response: &[u8]) -> Option<HttpReply<'_>> {
    let end = find_sub(response, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&response[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.strip_prefix("HTTP/1.1 ")?.get(..3)?;
    if from_decimal::<u16>(status).is_none_or(|code| code < 200) {
        return None;
    }
    let mut fields = Vec::new();
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        if Line::new(name.as_bytes(), value.as_bytes()).kind == Kind::Malformed {
            return None;
        }
        match name.as_str() {
            "content-length" => length = Some(from_decimal::<usize>(value)?),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => {}
            _ => fields.push((Cow::Owned(name), Cow::Owned(value.to_owned()))),
        }
    }
    let body = &response[end + 4..];
    if length.is_some_and(|length| length != body.len()) {
        return None;
    }
    Some(HttpReply {
        status: Cow::Owned(status.to_owned()),
        fields: Cow::Owned(fields),
        body: Body::Lent(body),
    })
}

#[cfg(test)]
#[path = "../../tests/unit/server/web.rs"]
mod tests;
