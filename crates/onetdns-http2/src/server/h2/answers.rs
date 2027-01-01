use crate::hpack::{encode_int, encode_literal, index_of, recent, Allowance};
use crate::huffman::LENGTH_VALUE;
use crate::media::DNS_MEDIA_TYPE;
use crate::server::MAX_AGE_VALUE;
use crate::table::entry_size;

const STATUS_200: u8 = index_of(":status", "200");
const CONTENT_TYPE: u8 = index_of("content-type", "");
const CACHE_CONTROL: u8 = index_of("cache-control", "");
const CONTENT_LENGTH: u8 = index_of("content-length", "");

const TYPE_SIZE: usize = entry_size("content-type".len() + DNS_MEDIA_TYPE.len());

#[derive(Default)]
pub(super) struct Answers {
    allowance: Allowance,
    typed: bool,
}

impl Answers {
    pub(super) const MAX_DNS: usize = Allowance::MAX_UPDATE
        + 1
        + (2 + DNS_MEDIA_TYPE.len())
        + (2 + MAX_AGE_VALUE.max_len())
        + (2 + LENGTH_VALUE.max_len());

    pub(super) fn limit(&mut self, size: u32) {
        self.allowance.limit(size);
        self.typed &= self.allowance.fits(TYPE_SIZE);
    }

    pub(super) fn begin(&mut self, out: &mut Vec<u8>) {
        self.allowance.announce(out);
    }

    pub(super) fn dns(&mut self, out: &mut Vec<u8>, len: usize, max_age: u32) {
        self.begin(out);
        out.push(0x80 | STATUS_200);
        if self.typed {
            out.push(0x80 | recent(0));
        } else {
            self.typed = self.allowance.fits(TYPE_SIZE);
            encode_literal(out, CONTENT_TYPE, DNS_MEDIA_TYPE, self.typed);
        }
        encode_int(out, CACHE_CONTROL.into(), 4, 0x00);
        MAX_AGE_VALUE.write(out, max_age);
        encode_int(out, CONTENT_LENGTH.into(), 4, 0x00);
        LENGTH_VALUE.write(out, len as u32);
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/server/h2/answers.rs"]
mod tests;
