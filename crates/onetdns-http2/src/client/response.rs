use crate::decimal;
use crate::line::{Kind, Line};
use crate::server::{
    Media, DNS_MEDIA_TYPE, MAX_DNS_MESSAGE, MAX_ODOH_MESSAGE, ODOH_MEDIA_TYPE,
    OHTTP_REQUEST_MEDIA_TYPE, OHTTP_RESPONSE_MEDIA_TYPE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObliviousMedia {
    Odoh,
    Ohttp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload {
    Dns,
    Odoh,
    Ohttp,
    KeyConfigs,
}

impl From<Option<ObliviousMedia>> for Payload {
    fn from(sealed: Option<ObliviousMedia>) -> Self {
        match sealed {
            None => Payload::Dns,
            Some(ObliviousMedia::Odoh) => Payload::Odoh,
            Some(ObliviousMedia::Ohttp) => Payload::Ohttp,
        }
    }
}

impl Payload {
    pub(super) fn request_type(self) -> Option<&'static str> {
        match self {
            Payload::Dns => Some(DNS_MEDIA_TYPE),
            Payload::Odoh => Some(ODOH_MEDIA_TYPE),
            Payload::Ohttp => Some(OHTTP_REQUEST_MEDIA_TYPE),
            Payload::KeyConfigs => None,
        }
    }

    pub(super) fn response_type(self) -> Option<&'static str> {
        match self {
            Payload::Dns => Some(DNS_MEDIA_TYPE),
            Payload::Odoh => Some(ODOH_MEDIA_TYPE),
            Payload::Ohttp => Some(OHTTP_RESPONSE_MEDIA_TYPE),
            Payload::KeyConfigs => None,
        }
    }

    fn is_answered_by(self, media: Media, content_type: &[u8]) -> bool {
        match self {
            Payload::Dns => media == Media::Dns,
            Payload::Odoh => media == Media::Oblivious,
            Payload::Ohttp => {
                content_type.eq_ignore_ascii_case(OHTTP_RESPONSE_MEDIA_TYPE.as_bytes())
            }
            Payload::KeyConfigs => true,
        }
    }

    fn max_body(self) -> usize {
        match self {
            Payload::Dns => MAX_DNS_MESSAGE,
            Payload::Odoh => MAX_ODOH_MESSAGE,
            Payload::Ohttp | Payload::KeyConfigs => usize::MAX,
        }
    }

    pub fn request_fields<'a>(
        self,
        authority: &'a str,
        path: &'a str,
        length: Option<&'a str>,
    ) -> impl Iterator<Item = (&'a str, &'a str)> + Clone {
        let method = if length.is_some() { "POST" } else { "GET" };
        let content = self.request_type().zip(length);
        [
            (":method", method),
            (":scheme", "https"),
            (":authority", authority),
            (":path", path),
        ]
        .into_iter()
        .chain(self.response_type().map(|media| ("accept", media)))
        .chain(content.map(|(media, _)| ("content-type", media)))
        .chain(content.map(|(_, length)| ("content-length", length)))
    }

    /// RFC 8484: DNS ID 0, so that caches can share answers.
    pub fn clear_id(self, body: &mut [u8]) {
        if let (Payload::Dns, Some(id)) = (self, body.first_chunk_mut::<2>()) {
            *id = [0; 2];
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpResponse {
    Body {
        body: Vec<u8>,
        age: u32,
    },
    /// A 200 without the content asked for is one too.
    Status(u16),
    NoRoom,
    Reset,
    /// Sending the request again on another connection is safe.
    Refused,
}

pub struct ResponseHead {
    payload: Payload,
    status: Option<u16>,
    length: Option<usize>,
    age: u32,
    content_types: usize,
    expected_type: bool,
    regular_seen: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    Head,
    Body(Awaited),
    Nothing(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Awaited {
    length: usize,
    declared: bool,
    age: u32,
}

impl ResponseHead {
    pub fn new(payload: Payload) -> Self {
        Self {
            payload,
            status: None,
            length: None,
            age: 0,
            content_types: 0,
            expected_type: payload.response_type().is_none(),
            regular_seen: false,
        }
    }

    pub fn field(&mut self, Line { kind, value, .. }: Line<'_>) -> bool {
        if kind == Kind::Status {
            let first = !self.regular_seen && self.status.is_none();
            self.status = status_code(value).filter(|_| first);
            return self.status.is_some();
        }
        self.regular_seen = true;
        match kind {
            Kind::ContentLength => {
                decimal(value).is_some_and(|length| self.length.replace(length).is_none())
            }
            Kind::ContentType(media) => {
                self.content_types += 1;
                self.expected_type = self.payload.is_answered_by(media, value);
                true
            }
            Kind::Age => {
                self.age = self.age.max(age_seconds(value));
                true
            }
            Kind::Host | Kind::Other => true,
            _ => false,
        }
    }

    pub fn after(&self) -> Option<After> {
        let status = self.status?;
        let most = self.payload.max_body();
        let wanted = self.expected_type
            && self.content_types <= 1
            && self.length.is_none_or(|length| length <= most);
        Some(match status {
            ..200 => After::Head,
            200 if wanted => After::Body(Awaited {
                length: self.length.unwrap_or(most),
                declared: self.length.is_some(),
                age: self.age,
            }),
            _ => After::Nothing(status),
        })
    }
}

impl Awaited {
    pub fn limit(self) -> usize {
        self.length
    }

    pub fn complete(self, body: Vec<u8>) -> Option<HttpResponse> {
        let age = self.age;
        let whole = !self.declared || body.len() == self.length;
        whole.then_some(HttpResponse::Body { body, age })
    }
}

/// RFC 9113 has no use for 101.
fn status_code(value: &[u8]) -> Option<u16> {
    let code = decimal(value).filter(|_| value.len() == 3)?;
    matches!(code, 100 | 102..=599).then_some(code as u16)
}

/// RFC 9111.
fn age_seconds(value: &[u8]) -> u32 {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    value.iter().fold(0u32, |secs, digit| {
        secs.saturating_mul(10)
            .saturating_add(u32::from(digit - b'0'))
    })
}

#[cfg(test)]
#[path = "../../tests/unit/client/response.rs"]
mod tests;
