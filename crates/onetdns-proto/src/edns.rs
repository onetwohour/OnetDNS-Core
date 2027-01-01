use crate::rdata::RecordType;
use crate::wire::{Reader, Writer};
use crate::ProtoError;

pub const EDNS_CLIENT_SUBNET: u16 = 8;

pub const EDNS_TCP_KEEPALIVE: u16 = 11;

pub const EDNS_PADDING: u16 = 12;

pub const EDE_OPTION: u16 = 15;

/// What dnsmasq `--add-mac` sends, under a code RFC 6891 leaves for local use.
pub const EDNS_CLIENT_MAC: u16 = 65001;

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

pub const EMPTY_OPT_LEN: usize = 11;

const OPTION_HEAD_LEN: usize = 4;

pub const fn opt_head(
    udp_payload: u16,
    dnssec_ok: bool,
    options_len: usize,
) -> [u8; EMPTY_OPT_LEN] {
    let [t0, t1] = RecordType::OPT.0.to_be_bytes();
    let [p0, p1] = udp_payload.to_be_bytes();
    let [l0, l1] = (options_len as u16).to_be_bytes();
    let flags = (dnssec_ok as u8) << 7;
    [0, t0, t1, p0, p1, 0, 0, flags, 0, l0, l1]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload: u16,
    pub version: u8,
    pub dnssec_ok: bool,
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
        let edns = Self {
            udp_payload,
            version,
            dnssec_ok: flags & 0x80 != 0,
            pad_to: 0,
            options: EdnsOptions::parse(r.bytes(len)?)?,
        };
        Ok((edns, u16::from(extended_rcode) << 4))
    }

    pub fn encode(&self, udp_payload: u16, rcode: u16, w: &mut Writer) {
        let options = self.options.as_bytes();
        let end = w.buf.len() + EMPTY_OPT_LEN + options.len();
        let padding = self.padding(end, w.limit());
        let padded = padding.map_or(0, |zeros| OPTION_HEAD_LEN + zeros);
        let mut head = opt_head(udp_payload, self.dnssec_ok, options.len() + padded);
        head[5] = (rcode >> 4) as u8;
        head[6] = self.version;
        w.push_array(head);
        w.push_bytes(options);
        if let Some(zeros) = padding {
            w.push_array(option_head(EDNS_PADDING, zeros));
            w.reserve_block(zeros);
        }
    }

    /// As far as the message may grow, since RFC 7830 puts its limit first.
    fn padding(&self, end: usize, limit: usize) -> Option<usize> {
        let block = usize::from(self.pad_to);
        let end = end + OPTION_HEAD_LEN;
        (block > 0 && end <= limit).then(|| end.next_multiple_of(block).min(limit) - end)
    }

    pub fn push_ede(&mut self, info_code: u16, extra_text: &str) -> bool {
        let parts = [&info_code.to_be_bytes()[..], extra_text.as_bytes()];
        self.options.push_parts(EDE_OPTION, parts)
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

    fn parse(wire: &[u8]) -> Result<Self, ProtoError> {
        let mut rest = wire;
        while !rest.is_empty() {
            let (_, after) = split_option(rest)
                .ok_or_else(|| ProtoError::Message("EDNS option is truncated".into()))?;
            rest = after;
        }
        Ok(Self::holding(wire.to_vec()))
    }

    fn holding(wire: Vec<u8>) -> Self {
        Self((!wire.is_empty()).then(|| Box::new(Held(wire))))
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

    pub fn iter(&self) -> impl Iterator<Item = (u16, &[u8])> + '_ {
        let mut rest = self.as_bytes();
        std::iter::from_fn(move || {
            let (option, after) = split_option(rest)?;
            rest = after;
            Some(option)
        })
    }

    pub fn get(&self, code: u16) -> Option<&[u8]> {
        self.iter()
            .find(|(held, _)| *held == code)
            .map(|(_, data)| data)
    }

    pub fn push(&mut self, code: u16, data: &[u8]) -> bool {
        self.push_parts(code, [data])
    }

    fn push_parts<const N: usize>(&mut self, code: u16, data: [&[u8]; N]) -> bool {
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
        while let Some(((code, data), _)) = split_option(&wire[read..]) {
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

type Split<'a> = ((u16, &'a [u8]), &'a [u8]);

fn split_option(wire: &[u8]) -> Option<Split<'_>> {
    let (&[c0, c1, l0, l1], rest) = wire.split_first_chunk()?;
    let (data, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes([l0, l1])))?;
    Some(((u16::from_be_bytes([c0, c1]), data), rest))
}

#[cfg(test)]
#[path = "../tests/unit/edns.rs"]
mod tests;
