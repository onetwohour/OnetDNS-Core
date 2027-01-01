//! Readers skip tags they do not know, so adding a field changes no saved log.

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use onetdns_core::{ClientSource, Transport};
use onetdns_proto::labels::MAX_NAME_LEN;
use onetdns_proto::rdata::WireRecord;
use onetdns_proto::walk::{record_at, skip_questions};
use onetdns_proto::{write_lower_labels, Name, RData, Reader, Record, RecordType};

use crate::action::Action;
use crate::anonymize::AnonymizePrefixes;

pub(crate) const HEADER_LEN: usize = 40;
const MAX_RECORD: usize = u16::MAX as usize;
const FIELD_HEAD: usize = 3;
const MAX_LISTED: usize = 5;
/// An SRV record is the longest: three numbers and a name.
const MAX_ANSWERS: usize = 2 + MAX_LISTED * (4 + 6 + MAX_NAME_LEN);
pub(super) const MAX_WITHOUT_TEXT: usize =
    HEADER_LEN + MAX_NAME_LEN + FIELD_HEAD + 2 + FIELD_HEAD + MAX_ANSWERS;

const LEN: usize = 0;
pub(super) const ACTION: usize = 2;
const TRANSPORT: usize = 3;
const TS: usize = 4;
const LATENCY: usize = 12;
const QTYPE: usize = 16;
const RCODE: usize = 18;
const FLAGS: usize = 20;
const FAMILY: usize = 22;
const NAME_LEN: usize = 23;
const CLIENT: usize = 24;

const RCODE_NONE: u16 = 0xFFFF;
const RCODE_DROPPED: u16 = 0xFFFE;

pub mod flag {
    pub const STAT: u16 = 1;
    pub const CACHE_HIT: u16 = 1 << 1;
    pub const SECURE: u16 = 1 << 2;
    pub const TRUNCATED: u16 = 1 << 3;
    pub const AUTHENTICATED: u16 = 1 << 4;
    pub const EDNS: u16 = 1 << 5;
    pub const DO: u16 = 1 << 6;
    pub const CD: u16 = 1 << 7;
    pub const RD: u16 = 1 << 8;
    pub const AUTHORITATIVE: u16 = 1 << 9;
}

pub(crate) const FLAG_NAMES: [(u16, &str); 9] = [
    (flag::CACHE_HIT, "cache_hit"),
    (flag::SECURE, "secure"),
    (flag::TRUNCATED, "truncated"),
    (flag::AUTHENTICATED, "authenticated"),
    (flag::EDNS, "edns"),
    (flag::DO, "do"),
    (flag::CD, "cd"),
    (flag::RD, "rd"),
    (flag::AUTHORITATIVE, "authoritative"),
];

/// These numbers are stored; never reuse one. 10 was the answers as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Tag {
    Reason = 1,
    Stage = 2,
    Detail = 3,
    /// A u16 count, then up to five answers, each a u16 type, a u16 length and its data.
    Answers = 4,
    Upstream = 5,
    Rule = 6,
    List = 7,
    ClientId = 8,
    ResponseSize = 9,
    Profile = 11,
    ProfileBy = 12,
}

impl Tag {
    const TEXT: [Tag; 8] = [
        Tag::Reason,
        Tag::Stage,
        Tag::Detail,
        Tag::Upstream,
        Tag::Rule,
        Tag::List,
        Tag::ClientId,
        Tag::Profile,
    ];

    fn is_text(code: u8) -> bool {
        Self::TEXT.iter().any(|tag| *tag as u8 == code)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rcode {
    #[default]
    None,
    Code(u16),
    Dropped,
}

impl Rcode {
    fn to_bits(self) -> u16 {
        match self {
            Rcode::None => RCODE_NONE,
            Rcode::Dropped => RCODE_DROPPED,
            Rcode::Code(code) => code & 0x0FFF,
        }
    }

    fn from_bits(bits: u16) -> Self {
        match bits {
            RCODE_NONE => Rcode::None,
            RCODE_DROPPED => Rcode::Dropped,
            code => Rcode::Code(code),
        }
    }

    pub fn name(self) -> Cow<'static, str> {
        match self {
            Rcode::None => Cow::Borrowed(""),
            Rcode::Dropped => Cow::Borrowed("DROPPED"),
            Rcode::Code(code) => rcode_name(code),
        }
    }

    pub(crate) fn from_name(name: &str) -> Rcode {
        match name {
            "DROPPED" => Rcode::Dropped,
            _ => RCODE_NAMES
                .iter()
                .find(|(_, known)| *known == name)
                .map(|(code, _)| *code)
                .or_else(|| {
                    name.strip_prefix("UNKNOWN(")?
                        .strip_suffix(')')?
                        .parse()
                        .ok()
                })
                .map_or(Rcode::None, Rcode::Code),
        }
    }
}

const RCODE_NAMES: [(u16, &str); 19] = [
    (0, "NOERROR"),
    (1, "FORMERR"),
    (2, "SERVFAIL"),
    (3, "NXDOMAIN"),
    (4, "NOTIMP"),
    (5, "REFUSED"),
    (6, "YXDOMAIN"),
    (7, "YXRRSET"),
    (8, "NXRRSET"),
    (9, "NOTAUTH"),
    (10, "NOTZONE"),
    (16, "BADVERS_OR_BADSIG"),
    (17, "BADKEY"),
    (18, "BADTIME"),
    (19, "BADMODE"),
    (20, "BADNAME"),
    (21, "BADALG"),
    (22, "BADTRUNC"),
    (23, "BADCOOKIE"),
];

pub fn rcode_name(code: u16) -> Cow<'static, str> {
    match RCODE_NAMES.iter().find(|(known, _)| *known == code) {
        Some((_, name)) => Cow::Borrowed(name),
        None => Cow::Owned(format!("UNKNOWN({code})")),
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub enum Answers<'a> {
    #[default]
    None,
    Wire(&'a [u8]),
    Records(&'a [Record]),
}

#[derive(Clone, Copy, Debug, Default)]
pub struct EventDiag<'a> {
    pub rcode: Rcode,
    pub reason: &'a str,
    pub stage: &'a str,
    pub detail: &'a str,
    pub answers: Answers<'a>,
    pub upstream: &'a str,
    pub rule: &'a str,
    pub list: &'a str,
    pub client_id: &'a str,
    pub profile: Option<(&'a str, ClientSource)>,
    pub flags: u16,
    pub response_size: u16,
    pub cache_lookups_and_hits: (u64, u64),
}

pub(crate) struct Entry<'a> {
    pub(crate) ts_us: u64,
    pub(crate) latency_us: u64,
    pub(crate) transport: Transport,
    pub(crate) action: Action,
    pub(crate) client: IpAddr,
    pub(crate) qname: Option<&'a [u8]>,
    pub(crate) qtype: Option<RecordType>,
    pub(crate) stat: bool,
    pub(crate) diag: &'a EventDiag<'a>,
}

pub(crate) fn encode(out: &mut Vec<u8>, entry: &Entry<'_>) {
    let start = out.len();
    let name = entry
        .qname
        .filter(|name| valid_wire_name(name))
        .unwrap_or(&[]);
    let mut header = [0u8; HEADER_LEN];
    header[ACTION] = entry.action.index() as u8;
    header[TRANSPORT] = entry.transport.index() as u8;
    header[TS..TS + 8].copy_from_slice(&entry.ts_us.to_le_bytes());
    let latency = u32::try_from(entry.latency_us).unwrap_or(u32::MAX);
    header[LATENCY..LATENCY + 4].copy_from_slice(&latency.to_le_bytes());
    let qtype = entry.qtype.map_or(0, |qtype| qtype.0);
    header[QTYPE..QTYPE + 2].copy_from_slice(&qtype.to_le_bytes());
    header[RCODE..RCODE + 2].copy_from_slice(&entry.diag.rcode.to_bits().to_le_bytes());
    let mut flags = entry.diag.flags & !flag::STAT;
    if entry.stat {
        flags |= flag::STAT;
    }
    header[FLAGS..FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
    match entry.client {
        IpAddr::V4(ip) => {
            header[FAMILY] = 4;
            header[CLIENT..CLIENT + 4].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            header[FAMILY] = 6;
            header[CLIENT..CLIENT + 16].copy_from_slice(&ip.octets());
        }
    }
    header[NAME_LEN] = name.len() as u8;
    out.reserve(HEADER_LEN + name.len() + 96);
    out.extend_from_slice(&header);
    out.extend_from_slice(name);

    let diag = entry.diag;
    if diag.response_size != 0 {
        put(
            out,
            start,
            Tag::ResponseSize,
            &diag.response_size.to_le_bytes(),
        );
    }
    write_answers(out, diag.answers);
    // Whole or not at all: a cut name could be another entry's.
    if !diag.client_id.is_empty() {
        put(out, start, Tag::ClientId, diag.client_id.as_bytes());
    }
    if let Some((policy, by)) = diag.profile {
        let by = [by.code()];
        if FIELD_HEAD + policy.len() + FIELD_HEAD + by.len() <= room(out, start) {
            put(out, start, Tag::Profile, policy.as_bytes());
            put(out, start, Tag::ProfileBy, &by);
        }
    }
    put_text(out, start, Tag::Reason, diag.reason);
    put_text(out, start, Tag::Stage, diag.stage);
    put_text(out, start, Tag::Upstream, diag.upstream);
    put_text(out, start, Tag::Rule, diag.rule);
    put_text(out, start, Tag::List, diag.list);
    put_text(out, start, Tag::Detail, diag.detail);

    let len = (out.len() - start) as u16;
    out[start + LEN..start + LEN + 2].copy_from_slice(&len.to_le_bytes());
}

#[derive(Debug, Default)]
pub(crate) struct Delivery {
    bytes: usize,
    truncated: bool,
    answered: bool,
    /// A header holds only the low four bits of an extended rcode.
    rcode: u8,
}

impl Delivery {
    pub(crate) fn add(&mut self, wire: &[u8]) {
        self.bytes = self.bytes.saturating_add(wire.len());
        let Some(header) = wire.get(..12) else {
            return;
        };
        self.truncated |= header[2] & 0x02 != 0;
        self.answered |= header[6] | header[7] != 0;
        if self.rcode == 0 {
            self.rcode = header[3] & 0x0F;
        }
    }

    pub(crate) fn cut(&mut self) {
        self.truncated |= self.bytes > 0;
    }
}

/// `record` must hold one record only.
pub(crate) fn add_response(record: &mut Vec<u8>, sent: &Delivery) {
    let rcode = match Rcode::from_bits(u16::from_le_bytes([record[RCODE], record[RCODE + 1]])) {
        _ if sent.bytes == 0 => Rcode::Dropped,
        Rcode::Code(code) if code & 0x0F == u16::from(sent.rcode) => Rcode::Code(code),
        _ => Rcode::Code(sent.rcode.into()),
    };
    record[RCODE..RCODE + 2].copy_from_slice(&rcode.to_bits().to_le_bytes());
    if sent.truncated {
        let flags = u16::from_le_bytes([record[FLAGS], record[FLAGS + 1]]) | flag::TRUNCATED;
        record[FLAGS..FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
    }
    if !sent.answered {
        if let Some(answers) = field_span(record, Tag::Answers) {
            record.drain(answers);
        }
    }
    let size = u16::try_from(sent.bytes).unwrap_or(u16::MAX);
    if size != 0 {
        put(record, 0, Tag::ResponseSize, &size.to_le_bytes());
    }
    let len = record.len() as u16;
    record[LEN..LEN + 2].copy_from_slice(&len.to_le_bytes());
}

fn field_span(record: &[u8], tag: Tag) -> Option<std::ops::Range<usize>> {
    let mut at = HEADER_LEN + record[NAME_LEN] as usize;
    while at + 3 <= record.len() {
        let end = at + 3 + u16::from_le_bytes([record[at + 1], record[at + 2]]) as usize;
        if end > record.len() {
            return None;
        }
        if record[at] == tag as u8 {
            return Some(at..end);
        }
        at = end;
    }
    None
}

fn profile_by(value: &[u8]) -> Option<ClientSource> {
    match value {
        [code] => ClientSource::from_code(*code),
        _ => None,
    }
}

fn room(out: &[u8], start: usize) -> usize {
    MAX_RECORD.saturating_sub(out.len() - start)
}

fn put(out: &mut Vec<u8>, start: usize, tag: Tag, value: &[u8]) {
    if FIELD_HEAD + value.len() <= room(out, start) {
        out.push(tag as u8);
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
        out.extend_from_slice(value);
    }
}

fn put_text(out: &mut Vec<u8>, start: usize, tag: Tag, text: &str) {
    if text.is_empty() {
        return;
    }
    let text = cut(text, room(out, start).saturating_sub(FIELD_HEAD));
    if !text.is_empty() {
        put(out, start, tag, text.as_bytes());
    }
}

fn write_answers(out: &mut Vec<u8>, answers: Answers) {
    let at = out.len();
    out.extend_from_slice(&[Tag::Answers as u8, 0, 0]);
    let written = match answers {
        Answers::None => None,
        Answers::Wire(wire) => list_wire(out, wire),
        Answers::Records(records) => {
            list_records(out, records);
            Some(())
        }
    };
    if written.is_none() {
        return out.truncate(at);
    }
    let len = (out.len() - at - FIELD_HEAD) as u16;
    out[at + 1..at + FIELD_HEAD].copy_from_slice(&len.to_le_bytes());
}

fn list_records(out: &mut Vec<u8>, records: &[Record]) {
    let total = u16::try_from(records.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&total.to_le_bytes());
    for record in records.iter().take(MAX_LISTED) {
        list(out, record.rtype, |out| {
            write_answer_data(out, &record.rdata);
        });
    }
}

fn list_wire(out: &mut Vec<u8>, wire: &[u8]) -> Option<()> {
    let total = u16::from_be_bytes([*wire.get(6)?, *wire.get(7)?]);
    out.extend_from_slice(&total.to_le_bytes());
    let mut pos = skip_questions(wire)?;
    for _ in 0..usize::from(total).min(MAX_LISTED) {
        let (record, end) = record_at(wire, pos)?;
        pos = end;
        list(out, record.rtype, |out| {
            copy_answer_data(out, &wire[..end], &record)
        })?;
    }
    Some(())
}

fn list<T>(out: &mut Vec<u8>, rtype: RecordType, write: impl FnOnce(&mut Vec<u8>) -> T) -> T {
    let at = out.len();
    out.extend_from_slice(&rtype.0.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    let written = write(out);
    let len = (out.len() - at - 4) as u16;
    out[at + 2..at + 4].copy_from_slice(&len.to_le_bytes());
    written
}

fn copy_answer_data(out: &mut Vec<u8>, wire: &[u8], record: &WireRecord) -> Option<()> {
    let name_at = match record.rtype {
        RecordType::A | RecordType::AAAA => {
            out.extend_from_slice(record.rdata);
            return Some(());
        }
        RecordType::TXT => {
            if let Some((&len, text)) = record.rdata.split_first() {
                out.extend_from_slice(text.get(..usize::from(len))?);
            }
            return Some(());
        }
        RecordType::CNAME
        | RecordType::NS
        | RecordType::PTR
        | RecordType::DNAME
        | RecordType::SOA => 0,
        RecordType::MX => 2,
        RecordType::SRV => 6,
        _ => return Some(()),
    };
    out.extend_from_slice(record.rdata.get(..name_at)?);
    let mut name = Reader::new(wire);
    name.pos = wire.len() - record.rdata.len() + name_at;
    let mut space = [0; MAX_NAME_LEN];
    out.extend_from_slice(Name::read(&mut name, &mut space).ok()?);
    Some(())
}

/// Raw, so the worker formats nothing.
fn write_answer_data(out: &mut Vec<u8>, rdata: &RData) {
    match rdata {
        RData::A(ip) => out.extend_from_slice(&ip.octets()),
        RData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
        RData::Cname(name) | RData::Ns(name) | RData::Ptr(name) | RData::Dname(name) => {
            out.extend_from_slice(name.as_uncompressed_wire())
        }
        RData::Mx {
            preference,
            exchange,
        } => {
            out.extend_from_slice(&preference.to_be_bytes());
            out.extend_from_slice(exchange.as_uncompressed_wire());
        }
        RData::Txt(parts) => {
            if let Some(first) = parts.first() {
                out.extend_from_slice(&first[..first.len().min(255)]);
            }
        }
        RData::Soa(soa) => out.extend_from_slice(soa.mname.as_uncompressed_wire()),
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            for number in [priority, weight, port] {
                out.extend_from_slice(&number.to_be_bytes());
            }
            out.extend_from_slice(target.as_uncompressed_wire());
        }
        _ => {}
    }
}

fn answers(value: &[u8]) -> impl Iterator<Item = (RecordType, &[u8])> {
    let mut at = 2;
    std::iter::from_fn(move || {
        let head = value.get(at..at + 4)?;
        let len = u16::from_le_bytes([head[2], head[3]]) as usize;
        let data = &value[at + 4..at + 4 + len];
        at += 4 + len;
        Some((RecordType(u16::from_le_bytes([head[0], head[1]])), data))
    })
}

fn valid_answers(value: &[u8]) -> bool {
    if value.len() < 2 {
        return false;
    }
    let mut at = 2;
    let mut listed = 0;
    while at < value.len() {
        let Some(head) = value.get(at..at + 4) else {
            return false;
        };
        let len = u16::from_le_bytes([head[2], head[3]]) as usize;
        let Some(data) = value.get(at + 4..at + 4 + len) else {
            return false;
        };
        if !valid_answer_data(RecordType(u16::from_le_bytes([head[0], head[1]])), data) {
            return false;
        }
        listed += 1;
        at += 4 + len;
    }
    listed <= MAX_LISTED
}

fn valid_answer_data(rtype: RecordType, data: &[u8]) -> bool {
    match rtype {
        RecordType::A => data.len() == 4,
        RecordType::AAAA => data.len() == 16,
        RecordType::CNAME
        | RecordType::NS
        | RecordType::PTR
        | RecordType::DNAME
        | RecordType::SOA => valid_wire_name(data),
        RecordType::MX => data.len() > 2 && valid_wire_name(&data[2..]),
        RecordType::SRV => data.len() > 6 && valid_wire_name(&data[6..]),
        RecordType::TXT => data.len() <= 255,
        _ => data.is_empty(),
    }
}

fn write_answers_text(out: &mut impl fmt::Write, value: &[u8]) -> fmt::Result {
    let total = usize::from(u16::from_le_bytes([value[0], value[1]]));
    let mut listed = 0;
    for (rtype, data) in answers(value) {
        if listed > 0 {
            out.write_str(" · ")?;
        }
        out.write_str(rtype.name())?;
        write_answer_brief(out, rtype, data)?;
        listed += 1;
    }
    if total > listed {
        if listed > 0 {
            out.write_str(" · ")?;
        }
        write!(out, "+{} more", total - listed)?;
    }
    Ok(())
}

fn write_answer_brief(out: &mut impl fmt::Write, rtype: RecordType, data: &[u8]) -> fmt::Result {
    match rtype {
        RecordType::A => {
            let octets: [u8; 4] = data.try_into().map_err(|_| fmt::Error)?;
            write!(out, " {}", Ipv4Addr::from(octets))
        }
        RecordType::AAAA => {
            let octets: [u8; 16] = data.try_into().map_err(|_| fmt::Error)?;
            write!(out, " {}", Ipv6Addr::from(octets))
        }
        RecordType::CNAME
        | RecordType::NS
        | RecordType::PTR
        | RecordType::DNAME
        | RecordType::SOA => {
            out.write_char(' ')?;
            write_name(out, wire_labels(data))
        }
        RecordType::MX => {
            write!(out, " {} ", u16::from_be_bytes([data[0], data[1]]))?;
            write_name(out, wire_labels(&data[2..]))
        }
        RecordType::SRV => {
            let number = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
            write!(out, " {} {} {} ", number(0), number(2), number(4))?;
            write_name(out, wire_labels(&data[6..]))
        }
        RecordType::TXT => {
            let text = String::from_utf8_lossy(data);
            if text.is_empty() {
                return Ok(());
            }
            out.write_char(' ')?;
            match text.char_indices().nth(60) {
                Some((end, _)) => {
                    out.write_str(&text[..end])?;
                    out.write_char('…')
                }
                None => out.write_str(&text),
            }
        }
        _ => Ok(()),
    }
}

fn wire_labels(wire: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = wire;
    std::iter::from_fn(move || {
        let (&len, after) = rest.split_first()?;
        let (label, after) = after.split_at_checked(len as usize).filter(|_| len != 0)?;
        rest = after;
        Some(label)
    })
}

fn write_name<'a>(
    out: &mut impl fmt::Write,
    labels: impl Iterator<Item = &'a [u8]>,
) -> fmt::Result {
    let mut labels = labels.peekable();
    if labels.peek().is_none() {
        return out.write_char('.');
    }
    write_lower_labels(out, labels)
}

pub(crate) fn cut(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

pub fn write_rdata_summary<'a>(
    out: &mut impl fmt::Write,
    records: impl ExactSizeIterator<Item = (RecordType, &'a RData)>,
) -> fmt::Result {
    let total = records.len();
    for (index, (rtype, rdata)) in records.take(MAX_LISTED).enumerate() {
        if index > 0 {
            out.write_str(" · ")?;
        }
        out.write_str(rtype.name())?;
        write_rdata_brief(out, rdata)?;
    }
    if total > MAX_LISTED {
        write!(out, " · +{} more", total - MAX_LISTED)?;
    }
    Ok(())
}

fn write_rdata_brief(out: &mut impl fmt::Write, rdata: &RData) -> fmt::Result {
    match rdata {
        RData::A(ip) => write!(out, " {ip}"),
        RData::Aaaa(ip) => write!(out, " {ip}"),
        RData::Cname(n) | RData::Ns(n) | RData::Ptr(n) | RData::Dname(n) => {
            out.write_char(' ')?;
            write_name(out, n.labels())
        }
        RData::Mx {
            preference,
            exchange,
        } => {
            write!(out, " {preference} ")?;
            write_name(out, exchange.labels())
        }
        RData::Txt(parts) => {
            let Some(first) = parts.first() else {
                return Ok(());
            };
            let text = String::from_utf8_lossy(first);
            if text.is_empty() {
                return Ok(());
            }
            out.write_char(' ')?;
            match text.char_indices().nth(60) {
                Some((end, _)) => {
                    out.write_str(&text[..end])?;
                    out.write_char('…')
                }
                None => out.write_str(&text),
            }
        }
        RData::Soa(soa) => {
            out.write_char(' ')?;
            write_name(out, soa.mname.labels())
        }
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            write!(out, " {priority} {weight} {port} ")?;
            write_name(out, target.labels())
        }
        _ => Ok(()),
    }
}

pub(crate) fn valid_wire_name(wire: &[u8]) -> bool {
    if wire.is_empty() || wire.len() > MAX_NAME_LEN {
        return false;
    }
    let mut at = 0;
    while let Some(&len) = wire.get(at) {
        if len == 0 {
            return at + 1 == wire.len();
        }
        if len > 63 {
            return false;
        }
        at += 1 + len as usize;
    }
    false
}

pub(crate) fn frames(mut bytes: &[u8]) -> impl Iterator<Item = Frame<'_>> + Clone {
    std::iter::from_fn(move || {
        let frame = Frame::parse(bytes)?;
        bytes = &bytes[frame.0.len()..];
        Some(frame)
    })
}

#[derive(Clone, Copy)]
pub(crate) struct Frame<'a>(&'a [u8]);

impl<'a> Frame<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let len = u16::from_le_bytes(bytes.get(LEN..LEN + 2)?.try_into().ok()?) as usize;
        if len < HEADER_LEN {
            return None;
        }
        bytes.get(..len).map(Self)
    }

    pub(crate) fn bytes(&self) -> &'a [u8] {
        self.0
    }

    pub(crate) fn ts_us(&self) -> u64 {
        u64::from_le_bytes(self.0[TS..TS + 8].try_into().unwrap_or_default())
    }

    /// Only for one that `encode` wrote here or `view` has passed.
    pub(crate) fn known(self) -> RecordView<'a> {
        RecordView(self.0)
    }

    pub(crate) fn view(self) -> Option<RecordView<'a>> {
        let (record, len) = (self.0, self.0.len());
        if record[ACTION] as usize >= Action::ALL.len()
            || record[TRANSPORT] as usize >= Transport::COUNT
            || !matches!(record[FAMILY], 4 | 6)
            || u16::from_le_bytes([record[RCODE], record[RCODE + 1]]) > 0x0FFF
                && !matches!(
                    u16::from_le_bytes([record[RCODE], record[RCODE + 1]]),
                    RCODE_NONE | RCODE_DROPPED
                )
        {
            return None;
        }
        let name_end = HEADER_LEN + record[NAME_LEN] as usize;
        let name = record.get(HEADER_LEN..name_end)?;
        if !name.is_empty() && !valid_wire_name(name) {
            return None;
        }
        let mut at = name_end;
        while at < len {
            let tag = record[at];
            let value_len = u16::from_le_bytes(record.get(at + 1..at + 3)?.try_into().ok()?);
            let value = record.get(at + 3..at + 3 + value_len as usize)?;
            if Tag::is_text(tag) && std::str::from_utf8(value).is_err() {
                return None;
            }
            if tag == Tag::ResponseSize as u8 && value.len() != 2
                || tag == Tag::Answers as u8 && !valid_answers(value)
                || tag == Tag::ProfileBy as u8 && profile_by(value).is_none()
            {
                return None;
            }
            at += 3 + value.len();
        }
        Some(RecordView(record))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RecordView<'a>(&'a [u8]);

impl<'a> RecordView<'a> {
    pub(crate) fn bytes(&self) -> &'a [u8] {
        self.0
    }

    pub(crate) fn action(&self) -> Action {
        Action::ALL[self.0[ACTION] as usize]
    }

    pub(crate) fn transport(&self) -> Transport {
        Transport::ALL[self.0[TRANSPORT] as usize]
    }

    pub(crate) fn ts_us(&self) -> u64 {
        Frame(self.0).ts_us()
    }

    pub(crate) fn latency_us(&self) -> u32 {
        u32::from_le_bytes(self.0[LATENCY..LATENCY + 4].try_into().unwrap_or_default())
    }

    pub(crate) fn qtype(&self) -> Option<RecordType> {
        let qtype = u16::from_le_bytes([self.0[QTYPE], self.0[QTYPE + 1]]);
        (qtype != 0).then_some(RecordType(qtype))
    }

    pub(crate) fn rcode(&self) -> Rcode {
        Rcode::from_bits(u16::from_le_bytes([self.0[RCODE], self.0[RCODE + 1]]))
    }

    pub(crate) fn flags(&self) -> u16 {
        u16::from_le_bytes([self.0[FLAGS], self.0[FLAGS + 1]])
    }

    pub(crate) fn client(&self) -> IpAddr {
        let bytes = &self.0[CLIENT..CLIENT + 16];
        if self.0[FAMILY] == 4 {
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        } else {
            let octets: [u8; 16] = bytes.try_into().unwrap_or_default();
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }

    pub(crate) fn name_wire(&self) -> &'a [u8] {
        &self.0[HEADER_LEN..HEADER_LEN + self.0[NAME_LEN] as usize]
    }

    pub(crate) fn name(&self) -> Option<Name> {
        let wire = self.name_wire();
        if wire.is_empty() {
            None
        } else {
            Name::from_uncompressed_wire(wire)
        }
    }

    pub(crate) fn lower_name_wire<'b>(&self, out: &'b mut [u8; 255]) -> Option<&'b [u8]> {
        let wire = self.name_wire();
        if wire.is_empty() {
            return None;
        }
        // Length bytes are below 64, so lowering the whole wire touches only the labels.
        let lower = &mut out[..wire.len()];
        for (to, from) in lower.iter_mut().zip(wire) {
            *to = from.to_ascii_lowercase();
        }
        Some(lower)
    }

    fn field(&self, tag: Tag) -> Option<&'a [u8]> {
        field_span(self.0, tag).map(|span| &self.0[span.start + 3..span.end])
    }

    pub(crate) fn tag_mask(&self) -> u32 {
        let mut mask = 0;
        let mut at = HEADER_LEN + self.0[NAME_LEN] as usize;
        while at + 3 <= self.0.len() {
            if self.0[at] < 32 {
                mask |= 1 << self.0[at];
            }
            at += 3 + u16::from_le_bytes([self.0[at + 1], self.0[at + 2]]) as usize;
        }
        mask
    }

    pub(crate) fn upstream(&self) -> &'a str {
        match self.text(Tag::Upstream) {
            "" if self.flags() & flag::CACHE_HIT != 0 => "cache",
            upstream => upstream,
        }
    }

    pub(crate) fn write_answers(&self, out: &mut String) {
        if let Some(value) = self.field(Tag::Answers) {
            let _ = write_answers_text(out, value);
        }
    }

    pub(crate) fn text(&self, tag: Tag) -> &'a str {
        self.field(tag)
            .and_then(|value| std::str::from_utf8(value).ok())
            .unwrap_or("")
    }

    pub(crate) fn profile_by(&self) -> Option<ClientSource> {
        self.field(Tag::ProfileBy).and_then(profile_by)
    }

    pub(crate) fn response_size(&self) -> u16 {
        self.field(Tag::ResponseSize)
            .and_then(|value| value.try_into().ok())
            .map(u16::from_le_bytes)
            .unwrap_or(0)
    }
}

/// An address of a family this version does not know is cleared.
pub(crate) fn mask_records(bytes: &mut [u8], prefixes: AnonymizePrefixes) {
    let mut at = 0;
    while let Some(len) = Frame::parse(&bytes[at..]).map(|record| record.bytes().len()) {
        mask_client(&mut bytes[at..at + len], prefixes);
        at += len;
    }
}

fn mask_client(bytes: &mut [u8], prefixes: AnonymizePrefixes) {
    let Some(family) = Frame::parse(bytes).map(|frame| frame.0[FAMILY]) else {
        return;
    };
    let client = &mut bytes[CLIENT..CLIENT + 16];
    let address = match family {
        4 => IpAddr::from(<[u8; 4]>::try_from(&client[..4]).unwrap_or_default()),
        6 => IpAddr::from(<[u8; 16]>::try_from(&*client).unwrap_or_default()),
        _ => {
            client.fill(0);
            return;
        }
    };
    match prefixes.mask(address) {
        IpAddr::V4(ip) => client[..4].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => client.copy_from_slice(&ip.octets()),
    }
}

pub(crate) fn write_name_text(out: &mut String, wire: &[u8]) {
    if !wire.is_empty() {
        let _ = write_name(out, wire_labels(wire));
    }
}

#[cfg(test)]
#[path = "../../tests/unit/querylog/record.rs"]
mod tests;
