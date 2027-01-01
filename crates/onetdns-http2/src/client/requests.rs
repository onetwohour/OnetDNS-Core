use super::Payload;
use crate::frame::DEFAULT_MAX_FRAME;
use crate::hpack::{encode_field, encode_int, encode_literal, index_of, recent, Allowance};
use crate::huffman::LENGTH_VALUE;
use crate::table::entry_size;
use crate::text::StackStr;

const POST: u8 = index_of(":method", "POST");
const HTTPS: u8 = index_of(":scheme", "https");
const AUTHORITY: u8 = index_of(":authority", "");
const PATH: u8 = index_of(":path", "/");
const ACCEPT: u8 = index_of("accept", "");
const CONTENT_TYPE: u8 = index_of("content-type", "");
const CONTENT_LENGTH: u8 = index_of("content-length", "");

#[derive(Default)]
pub(super) struct Requests {
    allowance: Allowance,
    added: Option<Added>,
}

struct Added {
    payload: Payload,
    authority: Box<str>,
    path: Box<str>,
    size: usize,
}

impl Requests {
    pub(super) fn limit(&mut self, size: u32) {
        self.allowance.limit(size);
        self.added.take_if(|added| !self.allowance.fits(added.size));
    }

    pub(super) fn encode(
        &mut self,
        out: &mut Vec<u8>,
        payload: Payload,
        authority: &str,
        path: &str,
        length: Option<usize>,
    ) -> bool {
        let (start, before) = (out.len(), self.allowance);
        self.write(out, payload, authority, path, length);
        let fits = out.len() - start <= DEFAULT_MAX_FRAME;
        if !fits {
            out.truncate(start);
            self.allowance = before;
        }
        fits
    }

    fn write(
        &mut self,
        out: &mut Vec<u8>,
        payload: Payload,
        authority: &str,
        path: &str,
        length: Option<usize>,
    ) {
        self.allowance.announce(out);
        let types = payload.request_type().zip(payload.response_type());
        let Some(((content_type, accept), length)) = types.zip(length) else {
            let length = length.map(StackStr::<20>::new);
            let length = length.as_ref().map(StackStr::as_str);
            for (name, value) in payload.request_fields(authority, path, length) {
                encode_field(out, name, value);
            }
            return;
        };
        out.extend([0x80 | POST, 0x80 | HTTPS]);
        let known = self.added.as_ref();
        if let Some(known) = known.filter(|known| known.is_for(payload, authority)) {
            out.push(0x80 | recent(3));
            if *known.path == *path {
                out.push(0x80 | recent(2));
            } else {
                encode_literal(out, PATH, path, false);
            }
            out.extend([0x80 | recent(1), 0x80 | recent(0)]);
        } else {
            let lines = [
                (AUTHORITY, ":authority", authority),
                (PATH, ":path", path),
                (ACCEPT, "accept", accept),
                (CONTENT_TYPE, "content-type", content_type),
            ];
            let size = |&(_, name, value): &(u8, &str, &str)| entry_size(name.len() + value.len());
            let size = lines.iter().map(size).sum();
            let adds = self.allowance.fits(size);
            for (name, _, value) in lines {
                encode_literal(out, name, value, adds);
            }
            self.added = adds.then(|| Added {
                payload,
                authority: authority.into(),
                path: path.into(),
                size,
            });
        }
        encode_int(out, CONTENT_LENGTH.into(), 4, 0x00);
        LENGTH_VALUE.write(out, length as u32);
    }
}

impl Added {
    fn is_for(&self, payload: Payload, authority: &str) -> bool {
        self.payload == payload && *self.authority == *authority
    }
}

#[cfg(test)]
#[path = "../../tests/unit/client/requests.rs"]
mod tests;
