use crate::huffman;
use crate::server::Media;
use crate::{token_byte, valid_field_value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Method(Method),
    Scheme { https: bool },
    Authority,
    Path,
    Status,
    Host,
    ContentLength,
    ContentType(Media),
    Te { trailers: bool },
    Age,
    Connection,
    Other,
    Malformed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line<'a> {
    pub kind: Kind,
    pub name: &'a [u8],
    pub value: &'a [u8],
}

impl Method {
    pub const fn of(name: &[u8]) -> Self {
        match name {
            b"GET" => Method::Get,
            b"POST" => Method::Post,
            _ => Method::Other,
        }
    }
}

impl Kind {
    const fn of(name: &[u8], value: &[u8]) -> Self {
        match name {
            b":method" => Kind::Method(Method::of(value)),
            b":scheme" => Kind::Scheme {
                https: matches!(value, b"https"),
            },
            b":authority" => Kind::Authority,
            b":path" => Kind::Path,
            b":status" => Kind::Status,
            b"host" => Kind::Host,
            b"content-length" => Kind::ContentLength,
            b"content-type" => Kind::ContentType(Media::of(value)),
            b"te" => Kind::Te {
                trailers: matches!(value, b"trailers"),
            },
            b"age" => Kind::Age,
            b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding"
            | b"upgrade" => Kind::Connection,
            _ => Kind::Other,
        }
    }

    pub fn may_trail(self) -> bool {
        matches!(
            self,
            Kind::Host | Kind::ContentLength | Kind::ContentType(_) | Kind::Age | Kind::Other
        )
    }
}

impl<'a> Line<'a> {
    /// A CR or LF in a value could make headers or split the response.
    pub fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        let kind = Kind::of(name, value);
        let sound = (kind != Kind::Other || valid_name(name)) && valid_field_value(value);
        Self {
            kind: if sound { kind } else { Kind::Malformed },
            name,
            value,
        }
    }
}

impl Line<'static> {
    pub const fn known(name: &'static str, value: &'static str) -> Self {
        let (name, value) = (name.as_bytes(), value.as_bytes());
        Self {
            kind: Kind::of(name, value),
            name,
            value,
        }
    }
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|&byte| !byte.is_ascii_uppercase() && token_byte(byte))
}

pub(crate) const fn same_text(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut at = 0;
    while at < a.len() {
        if !a[at].eq_ignore_ascii_case(&b[at]) {
            return false;
        }
        at += 1;
    }
    true
}

pub const fn position(table: &[Line<'_>], name: &str, value: &str) -> usize {
    let mut at = 0;
    while !(same_text(table[at].name, name.as_bytes())
        && same_text(table[at].value, value.as_bytes()))
    {
        at += 1;
    }
    at
}

#[derive(Clone, Copy, Debug)]
pub enum Coded<'a> {
    Plain(&'a [u8]),
    Huffman(&'a [u8]),
}

impl<'a> Coded<'a> {
    fn read(self, scratch: &mut Vec<u8>) -> Option<Option<&'a [u8]>> {
        match self {
            Coded::Plain(text) => Some(Some(text)),
            Coded::Huffman(bytes) => huffman::decode(scratch, bytes).map(|()| None),
        }
    }
}

pub struct Named<'a> {
    name: Option<&'a [u8]>,
    scratch: &'a mut Vec<u8>,
}

impl<'a> Named<'a> {
    pub fn known(name: &'a [u8], scratch: &'a mut Vec<u8>) -> Self {
        scratch.clear();
        Self {
            name: Some(name),
            scratch,
        }
    }

    pub fn copied(name: &[u8], scratch: &'a mut Vec<u8>) -> Self {
        scratch.clear();
        scratch.extend_from_slice(name);
        Self {
            name: None,
            scratch,
        }
    }

    pub fn coded(name: Coded<'a>, scratch: &'a mut Vec<u8>) -> Option<Self> {
        scratch.clear();
        let name = name.read(scratch)?;
        Some(Self { name, scratch })
    }

    pub fn with(self, value: Coded<'a>) -> Option<Line<'a>> {
        let Self { name, scratch } = self;
        let name_len = scratch.len();
        let value = value.read(scratch)?;
        let (own_name, own_value) = scratch.split_at(name_len);
        Some(Line::new(
            name.unwrap_or(own_name),
            value.unwrap_or(own_value),
        ))
    }
}

#[cfg(test)]
#[path = "../tests/unit/line.rs"]
mod tests;
