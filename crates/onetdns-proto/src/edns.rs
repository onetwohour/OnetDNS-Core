use crate::rdata::RecordType;
use crate::walk::{record_at, skip_questions};
use crate::wire::{Reader, Writer, HEADER_LEN};
use crate::ProtoError;

pub const EDNS_NSID: u16 = 3;

pub const EDNS_CLIENT_SUBNET: u16 = 8;

pub const EDNS_COOKIE: u16 = 10;

pub const EDNS_TCP_KEEPALIVE: u16 = 11;

pub const EDNS_PADDING: u16 = 12;

pub const EDE_OPTION: u16 = 15;

/// What dnsmasq `--add-mac` sends, under a code RFC 6891 leaves for local use.
pub const EDNS_CLIENT_MAC: u16 = 65001;

pub fn is_hop_by_hop(code: u16) -> bool {
    matches!(
        code,
        EDNS_NSID | EDNS_COOKIE | EDNS_TCP_KEEPALIVE | EDNS_PADDING | EDNS_CLIENT_MAC
    )
}

pub mod ede_code {

    pub const OTHER: u16 = 0;

    pub const STALE_ANSWER: u16 = 3;

    pub const DNSSEC_BOGUS: u16 = 6;

    pub const SIGNATURE_EXPIRED: u16 = 7;

    pub const BLOCKED: u16 = 15;

    pub const CENSORED: u16 = 16;

    pub const FILTERED: u16 = 17;

    pub const PROHIBITED: u16 = 18;

    pub const NO_REACHABLE_AUTHORITY: u16 = 22;

    pub const NETWORK_ERROR: u16 = 23;
    pub const UNSUPPORTED_NSEC3_ITERATIONS: u16 = 27;
}

/// No IPv6 path fragments the minimum MTU, less the IPv6 and UDP headers.
pub const UNFRAGMENTED_UDP_PAYLOAD: u16 = 1280 - 40 - 8;

/// RFC 8467.
pub const QUERY_PADDING_BLOCK: u16 = 128;
pub const RESPONSE_PADDING_BLOCK: u16 = 468;

pub const EMPTY_OPT_LEN: usize = 11;

const EXTENDED_RCODE_AT: usize = 5;

const OPTION_HEAD_LEN: usize = 4;

pub const fn empty_opt(udp_payload: u16, dnssec_ok: bool) -> [u8; EMPTY_OPT_LEN] {
    let [t0, t1] = RecordType::OPT.0.to_be_bytes();
    let [p0, p1] = udp_payload.to_be_bytes();
    [0, t0, t1, p0, p1, 0, 0, (dnssec_ok as u8) << 7, 0, 0, 0]
}

#[must_use]
pub struct OptWriter<'w> {
    w: &'w mut Writer,
    start: usize,
}

impl Writer {
    #[inline]
    pub fn append_opt(&mut self, udp_payload: u16, dnssec_ok: bool) -> OptWriter<'_> {
        count_additional(&mut self.buf);
        OptWriter::new(self, empty_opt(udp_payload, dnssec_ok))
    }

    pub fn pad_query(&mut self, udp_payload: u16) {
        let Some(start) = skip_questions(&self.buf) else {
            return;
        };
        let opt = match record_at(&self.buf, start) {
            None if start == self.buf.len() => self.append_opt(udp_payload, false),
            Some((opt, end)) if opt.rtype == RecordType::OPT && end == self.buf.len() => {
                OptWriter { w: self, start }
            }
            _ => return,
        };
        opt.finish(QUERY_PADDING_BLOCK);
    }
}

impl<'w> OptWriter<'w> {
    fn new(w: &'w mut Writer, empty: [u8; EMPTY_OPT_LEN]) -> Self {
        let start = w.buf.len();
        w.push_array(empty);
        Self { w, start }
    }

    pub fn set_extended_rcode(&mut self, rcode: u16) {
        if let Some(upper) = self.w.buf.get_mut(self.start + EXTENDED_RCODE_AT) {
            *upper = (rcode >> 4) as u8;
        }
    }

    #[inline]
    pub fn push(&mut self, code: u16, data: &[&[u8]]) {
        let len = data.iter().map(|part| part.len()).sum::<usize>();
        if self.w.reserve_append(OPTION_HEAD_LEN + len) {
            self.w.buf.extend_from_slice(&option_head(code, len));
            for part in data {
                self.w.buf.extend_from_slice(part);
            }
        }
    }

    pub fn push_ede(&mut self, info_code: u16, extra_text: &str) {
        self.push(
            EDE_OPTION,
            &[&info_code.to_be_bytes(), extra_text.as_bytes()],
        );
    }

    pub fn push_encoded(&mut self, options: &[u8]) {
        if !options.is_empty() {
            self.w.push_bytes(options);
        }
    }

    /// Pads as far as the message may grow, since RFC 7830 puts its limit first.
    pub fn finish(self, pad_to: u16) {
        let (w, block) = (self.w, usize::from(pad_to));
        let end = w.buf.len() + OPTION_HEAD_LEN;
        if block > 0 && end <= w.limit() {
            let zeros = end.next_multiple_of(block).min(w.limit()) - end;
            w.push_array(option_head(EDNS_PADDING, zeros));
            w.reserve_block(zeros);
        }
        w.backpatch_len(self.start + EMPTY_OPT_LEN - 2);
    }
}

fn count_additional(message: &mut [u8]) {
    if let Some([.., high, low]) = message.first_chunk_mut::<HEADER_LEN>() {
        [*high, *low] = (u16::from_be_bytes([*high, *low]) + 1).to_be_bytes();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload: u16,
    pub version: u8,
    pub dnssec_ok: bool,
    /// 0 for no Padding option; one that arrived reads as 1, an empty option.
    pub pad_to: u16,
    pub options: EdnsOptions,
}

impl Default for Edns {
    fn default() -> Self {
        Self {
            udp_payload: UNFRAGMENTED_UDP_PAYLOAD,
            version: 0,
            dnssec_ok: false,
            pad_to: 0,
            options: EdnsOptions::default(),
        }
    }
}

impl Edns {
    pub(crate) fn parse_after_type(r: &mut Reader) -> Result<(Self, u16), ProtoError> {
        let udp_payload = r.u16()?;
        let [extended_rcode, version, flags, _] = r.array()?;
        let len = usize::from(r.u16()?);
        let (options, padded) = EdnsOptions::parse(r.bytes(len)?)?;
        let edns = Self {
            udp_payload,
            version,
            dnssec_ok: flags & 0x80 != 0,
            pad_to: u16::from(padded),
            options,
        };
        Ok((edns, u16::from(extended_rcode) << 4))
    }

    pub fn encode(&self, udp_payload: u16, rcode: u16, w: &mut Writer) {
        let mut empty = empty_opt(udp_payload, self.dnssec_ok);
        empty[EXTENDED_RCODE_AT + 1] = self.version;
        let mut opt = OptWriter::new(w, empty);
        opt.set_extended_rcode(rcode);
        opt.push_encoded(self.options.as_bytes());
        opt.finish(self.pad_to);
    }

    pub fn append_to(&self, rcode: u16, w: &mut Writer) {
        count_additional(&mut w.buf);
        self.encode(self.udp_payload, rcode, w);
    }

    pub fn push_ede(&mut self, info_code: u16, extra_text: &str) -> bool {
        let parts = [&info_code.to_be_bytes()[..], extra_text.as_bytes()];
        self.options.push_parts(EDE_OPTION, &parts)
    }

    pub fn ede(&self) -> Option<(u16, String)> {
        let (code, text) = self.options.get(EDE_OPTION)?.split_first_chunk()?;
        let text = String::from_utf8_lossy(text).into_owned();
        Some((u16::from_be_bytes(*code), text))
    }
}

fn option_head(code: u16, len: usize) -> [u8; OPTION_HEAD_LEN] {
    let [c0, c1] = code.to_be_bytes();
    let [l0, l1] = (len as u16).to_be_bytes();
    [c0, c1, l0, l1]
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdnsOptions(Option<Box<Held>>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Held(Vec<u8>);

impl EdnsOptions {
    const MAX_LEN: usize = u16::MAX as usize;

    fn parse(wire: &[u8]) -> Result<(Self, bool), ProtoError> {
        let mut options = OptionReader::new(wire);
        let (mut kept, mut run, mut padded) = (Vec::new(), wire, false);
        while let Some((code, data)) = options.next() {
            if code == EDNS_PADDING {
                let rest = options.unread();
                let padding = OPTION_HEAD_LEN + data.len();
                kept.extend_from_slice(&run[..run.len() - rest.len() - padding]);
                (run, padded) = (rest, true);
            }
        }
        if !options.unread().is_empty() {
            return Err(ProtoError::Message("EDNS option is truncated".into()));
        }
        kept.extend_from_slice(run);
        let held = (!kept.is_empty()).then(|| Box::new(Held(kept)));
        Ok((Self(held), padded))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], |held| &held.0)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.0.as_ref().map_or(0, |held| {
            crate::heap_block(size_of::<Held>()) + crate::heap_block(held.0.capacity())
        })
    }

    pub fn iter(&self) -> OptionReader<'_> {
        OptionReader::new(self.as_bytes())
    }

    pub fn get(&self, code: u16) -> Option<&[u8]> {
        self.iter()
            .find(|(held, _)| *held == code)
            .map(|(_, data)| data)
    }

    pub fn push(&mut self, code: u16, data: &[u8]) -> bool {
        self.push_parts(code, &[data])
    }

    pub fn push_parts(&mut self, code: u16, data: &[&[u8]]) -> bool {
        let len = data.iter().map(|part| part.len()).sum::<usize>();
        if OPTION_HEAD_LEN + len > Self::MAX_LEN - self.as_bytes().len() {
            return false;
        }
        let Held(wire) = &mut **self.0.get_or_insert_default();
        wire.reserve(OPTION_HEAD_LEN + len);
        wire.extend_from_slice(&option_head(code, len));
        for part in data {
            wire.extend_from_slice(part);
        }
        true
    }

    pub fn set(&mut self, code: u16, data: &[u8]) -> bool {
        self.retain(|held| held != code);
        self.push(code, data)
    }

    pub fn retain(&mut self, keep: impl Fn(u16) -> bool) {
        let Some(Held(wire)) = self.0.as_deref_mut() else {
            return;
        };
        let (mut read, mut kept) = (0, 0);
        while let Some((code, data)) = OptionReader::new(&wire[read..]).next() {
            let end = read + OPTION_HEAD_LEN + data.len();
            if keep(code) {
                wire.copy_within(read..end, kept);
                kept += end - read;
            }
            read = end;
        }
        wire.truncate(kept);
        if kept == 0 {
            self.0 = None;
        }
    }
}

pub struct OptionReader<'a> {
    unread: &'a [u8],
}

impl<'a> OptionReader<'a> {
    pub fn new(options: &'a [u8]) -> Self {
        Self { unread: options }
    }

    pub fn unread(&self) -> &'a [u8] {
        self.unread
    }
}

impl<'a> Iterator for OptionReader<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (&[c0, c1, l0, l1], rest) = self.unread.split_first_chunk()?;
        let (data, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes([l0, l1])))?;
        self.unread = rest;
        Some((u16::from_be_bytes([c0, c1]), data))
    }
}

#[cfg(test)]
#[path = "../tests/unit/edns.rs"]
mod tests;
