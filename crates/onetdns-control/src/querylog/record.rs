//! One query of the log as bytes: a fixed header that searches and totals read in place, the name
//! in uncompressed wire form, then tagged fields. Readers skip tags they do not know, so a field can
//! be added without a new format or rewriting saved logs. A record holding a value only a later
//! version knows, such as a new action, is kept and masked like any other but not shown.

use std::borrow::Cow;
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use onetdns_core::{ClientSource, Transport};
use onetdns_proto::{Name, RData, Record, RecordType};

use crate::metrics::{Action, AnonymizePrefixes};

pub(crate) const HEADER_LEN: usize = 40;
/// Tagged fields that would grow a record past this are left out.
pub(crate) const MAX_RECORD: usize = 2048;
/// Text fields keep at most this many bytes, cut at a character boundary.
const MAX_TEXT: usize = 512;
/// Answers listed one by one; the rest are only counted.
const MAX_LISTED: usize = 5;
/// The longest answers field the wire cache keeps.
const MAX_ANSWERS: usize = 1024;

const LEN: usize = 0;
const ACTION: usize = 2;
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

/// Bits of a record's flags word.
pub mod flag {
    /// Counted in the top lists.
    pub const STAT: u16 = 1;
    /// Answered from the cache.
    pub const CACHE_HIT: u16 = 1 << 1;
    /// The response carried AD.
    pub const SECURE: u16 = 1 << 2;
    /// The response had TC set.
    pub const TRUNCATED: u16 = 1 << 3;
    /// The client proved who it is with a certificate or a token.
    pub const AUTHENTICATED: u16 = 1 << 4;
    /// The query carried OPT.
    pub const EDNS: u16 = 1 << 5;
    pub const DO: u16 = 1 << 6;
    pub const CD: u16 = 1 << 7;
    pub const RD: u16 = 1 << 8;
    /// The response had AA set.
    pub const AUTHORITATIVE: u16 = 1 << 9;
}

/// Flags as the API names them; [`flag::STAT`] is internal.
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

/// Tags of the fields after the name. Numbers are stored; never reuse one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Tag {
    Reason = 1,
    Stage = 2,
    Detail = 3,
    /// u16 count of the answer section, then up to five answers, each a u16 type, a u16 length
    /// and what the log shows of its data; see [`write_answer_data`].
    Answers = 4,
    Upstream = 5,
    Rule = 6,
    List = 7,
    ClientId = 8,
    /// u16, bytes of the response the client got.
    ResponseSize = 9,
    /// The answers as text, in records read from a log saved before answers were kept as data.
    AnswersText = 10,
    /// The name of the client entry the client matched.
    Profile = 11,
    /// One byte, the [`ClientSource::code`] of what matched [`Tag::Profile`].
    ProfileBy = 12,
}

impl Tag {
    const TEXT: [Tag; 9] = [
        Tag::Reason,
        Tag::Stage,
        Tag::Detail,
        Tag::Upstream,
        Tag::Rule,
        Tag::List,
        Tag::ClientId,
        Tag::AnswersText,
        Tag::Profile,
    ];

    fn is_text(code: u8) -> bool {
        Self::TEXT.iter().any(|tag| *tag as u8 == code)
    }
}

/// What the client got back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rcode {
    /// The log shows an empty rcode.
    #[default]
    None,
    Code(u16),
    /// No response was sent.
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

    /// Reads back what [`Rcode::name`] wrote; text it never writes reads as [`Rcode::None`].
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

/// The answer section of the response.
#[derive(Clone, Copy, Debug, Default)]
pub enum Answers<'a> {
    #[default]
    None,
    /// From [`encode_answers`], as the wire cache keeps it.
    Encoded(&'a [u8]),
    Records(&'a [Record]),
    /// Already text, as logs saved before answers were kept as data have them.
    Text(&'a str),
}

/// What a query's record holds besides the fields every query has.
#[derive(Clone, Copy, Debug, Default)]
pub struct EventDiag<'a> {
    pub rcode: Rcode,
    pub reason: &'a str,
    pub stage: &'a str,
    pub detail: &'a str,
    pub answers: Answers<'a>,
    pub upstream: &'a str,
    /// Empty when the rule belongs to no list.
    pub rule: &'a str,
    pub list: &'a str,
    pub client_id: &'a str,
    /// The client entry's name and what matched it.
    pub profile: Option<(&'a str, ClientSource)>,
    /// Bits from [`flag`].
    pub flags: u16,
    /// 0 when unknown.
    pub response_size: u16,
}

pub(crate) struct Entry<'a> {
    pub(crate) ts_us: u64,
    pub(crate) latency_us: u64,
    pub(crate) transport: Transport,
    pub(crate) action: Action,
    pub(crate) client: IpAddr,
    /// Uncompressed wire form.
    pub(crate) qname: Option<&'a [u8]>,
    pub(crate) qtype: Option<RecordType>,
    pub(crate) stat: bool,
    pub(crate) diag: &'a EventDiag<'a>,
}

/// Appends one record to `out`.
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
    // Who asked goes before the fields the cap cuts, and a policy whole or not at all: a cut name
    // could be another entry's.
    put_text(out, start, Tag::ClientId, diag.client_id);
    if let Some((policy, by)) = diag.profile {
        if 3 + policy.len() + 4 <= room(out, start) {
            out.push(Tag::Profile as u8);
            out.extend_from_slice(&(policy.len() as u16).to_le_bytes());
            out.extend_from_slice(policy.as_bytes());
            out.extend_from_slice(&[Tag::ProfileBy as u8, 1, 0, by.code()]);
        }
    }
    put_text(out, start, Tag::Reason, diag.reason);
    put_text(out, start, Tag::Stage, diag.stage);
    put_text(out, start, Tag::Upstream, diag.upstream);
    put_text(out, start, Tag::Rule, diag.rule);
    put_text(out, start, Tag::List, diag.list);
    if diag.response_size != 0 && room(out, start) >= 5 {
        out.push(Tag::ResponseSize as u8);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&diag.response_size.to_le_bytes());
    }
    match diag.answers {
        Answers::None => {}
        Answers::Encoded(value) => {
            if value.len() + 3 <= room(out, start) && valid_answers(value) {
                out.push(Tag::Answers as u8);
                out.extend_from_slice(&(value.len() as u16).to_le_bytes());
                out.extend_from_slice(value);
            }
        }
        Answers::Text(text) => put_text(out, start, Tag::AnswersText, text),
        Answers::Records(records) => {
            let limit = room(out, start).saturating_sub(3);
            if limit >= 2 {
                let at = out.len();
                out.extend_from_slice(&[Tag::Answers as u8, 0, 0]);
                append_answers(out, records, limit);
                let len = (out.len() - at - 3) as u16;
                out[at + 1..at + 3].copy_from_slice(&len.to_le_bytes());
            }
        }
    }
    // Last, since it is the longest and the first to be cut.
    put_text(out, start, Tag::Detail, diag.detail);

    let len = (out.len() - start) as u16;
    out[start + LEN..start + LEN + 2].copy_from_slice(&len.to_le_bytes());
}

/// The messages that went out for one query, as their headers tell.
#[derive(Debug, Default)]
pub(crate) struct Delivery {
    bytes: usize,
    truncated: bool,
    answered: bool,
    /// The first header rcode other than NOERROR. A header holds only the low four bits of an
    /// extended rcode.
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
}

/// Completes `record`, the only record in it, encoded before the response was, so that it shows
/// what the client got. A response the transport cut or replaced lost its answers, a replaced one
/// its rcode too, and a query that got nothing shows as dropped. A full record goes without the
/// size.
pub(crate) fn add_response(record: &mut Vec<u8>, sent: &Delivery) {
    let rcode = match Rcode::from_bits(u16::from_le_bytes([record[RCODE], record[RCODE + 1]])) {
        _ if sent.bytes == 0 => Rcode::Dropped,
        Rcode::Code(code) if code & 0x0F != u16::from(sent.rcode) => Rcode::Code(sent.rcode.into()),
        rcode => rcode,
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
    if size != 0 && room(record, 0) >= 5 {
        record.push(Tag::ResponseSize as u8);
        record.extend_from_slice(&2u16.to_le_bytes());
        record.extend_from_slice(&size.to_le_bytes());
    }
    let len = record.len() as u16;
    record[LEN..LEN + 2].copy_from_slice(&len.to_le_bytes());
}

/// Where the field with `tag` lies in `record`, from its tag to the end of its value.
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

/// Bytes a field value may still take in the record starting at `start`, after its tag and length.
fn room(out: &[u8], start: usize) -> usize {
    MAX_RECORD.saturating_sub(out.len() - start)
}

fn put_text(out: &mut Vec<u8>, start: usize, tag: Tag, text: &str) {
    if text.is_empty() {
        return;
    }
    let limit = room(out, start).saturating_sub(3).min(MAX_TEXT);
    let text = cut(text, limit);
    if text.is_empty() {
        return;
    }
    out.push(tag as u8);
    out.extend_from_slice(&(text.len() as u16).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

/// The answers field of a record, for keeping beside a cached response.
pub fn encode_answers(out: &mut Vec<u8>, records: &[Record]) {
    append_answers(out, records, MAX_ANSWERS);
}

/// Appends the answers field, `limit` bytes at most; answers that would pass it are only counted.
fn append_answers(out: &mut Vec<u8>, records: &[Record], limit: usize) {
    let start = out.len();
    let total = u16::try_from(records.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&total.to_le_bytes());
    for record in records.iter().take(MAX_LISTED) {
        let at = out.len();
        out.extend_from_slice(&record.rtype.0.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        write_answer_data(out, &record.rdata);
        if out.len() - start > limit {
            out.truncate(at);
            break;
        }
        let len = (out.len() - at - 4) as u16;
        out[at + 2..at + 4].copy_from_slice(&len.to_le_bytes());
    }
}

/// The bytes [`write_rdata_brief`] would format, so the worker formats nothing: the address
/// octets, the name in wire form, numbers big-endian before a name, or the first TXT string cut to
/// 255 bytes. Other types keep none.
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

/// The answers in `value`, a field [`valid_answers`] accepted.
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

/// Up to five answers as `TYPE value`, joined by ` · `, then how many more there were; the same
/// text [`write_rdata_summary`] gives.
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

/// [`write_rdata_brief`] with a space, from what [`write_answer_data`] kept.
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
            write_lower_wire_name(out, data)
        }
        RecordType::MX => {
            write!(out, " {} ", u16::from_be_bytes([data[0], data[1]]))?;
            write_lower_wire_name(out, &data[2..])
        }
        RecordType::SRV => {
            let number = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
            write!(out, " {} {} {} ", number(0), number(2), number(4))?;
            write_lower_wire_name(out, &data[6..])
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

/// As [`write_lower_name`] writes the name in `wire`.
fn write_lower_wire_name(out: &mut impl fmt::Write, wire: &[u8]) -> fmt::Result {
    let mut at = 0;
    while let Some(&len) = wire.get(at) {
        let Some(label) = wire.get(at + 1..at + 1 + len as usize).filter(|_| len != 0) else {
            break;
        };
        if at != 0 {
            out.write_char('.')?;
        }
        Lower(&mut *out).write_str(&String::from_utf8_lossy(label))?;
        at += 1 + len as usize;
    }
    Ok(())
}

fn cut(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Appends text up to a byte budget, cutting at a character boundary.
pub struct Capped<'a> {
    out: &'a mut Vec<u8>,
    left: usize,
}

impl fmt::Write for Capped<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let part = cut(s, self.left);
        self.out.extend_from_slice(part.as_bytes());
        self.left -= part.len();
        if part.len() < s.len() {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}

/// Writes ASCII letters in lower case.
struct Lower<'a, W: fmt::Write>(&'a mut W);

impl<W: fmt::Write> fmt::Write for Lower<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if !s.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.0.write_str(s);
        }
        for c in s.chars() {
            self.0.write_char(c.to_ascii_lowercase())?;
        }
        Ok(())
    }
}

/// As `Name::to_ascii_lower` writes it, without allocating.
fn write_lower_name(out: &mut impl fmt::Write, name: &Name) -> fmt::Result {
    for (index, label) in name.labels().enumerate() {
        if index != 0 {
            out.write_char('.')?;
        }
        Lower(&mut *out).write_str(&String::from_utf8_lossy(label))?;
    }
    Ok(())
}

/// Up to five answers as `TYPE value`, joined by ` · `, then how many more there were.
pub fn write_rdata_summary<'a>(
    out: &mut impl fmt::Write,
    records: impl ExactSizeIterator<Item = (RecordType, &'a RData)>,
) -> fmt::Result {
    const MAX: usize = 5;
    let total = records.len();
    for (index, (rtype, rdata)) in records.take(MAX).enumerate() {
        if index > 0 {
            out.write_str(" · ")?;
        }
        out.write_str(rtype.name())?;
        write_rdata_brief(out, rdata, true)?;
    }
    if total > MAX {
        write!(out, " · +{} more", total - MAX)?;
    }
    Ok(())
}

/// The part of the data a log reader needs; nothing for types it does not show. With `space`, a
/// value is preceded by one space.
pub fn write_rdata_brief(out: &mut impl fmt::Write, rdata: &RData, space: bool) -> fmt::Result {
    let sep = if space { " " } else { "" };
    match rdata {
        RData::A(ip) => write!(out, "{sep}{ip}"),
        RData::Aaaa(ip) => write!(out, "{sep}{ip}"),
        RData::Cname(n) | RData::Ns(n) | RData::Ptr(n) | RData::Dname(n) => {
            out.write_str(sep)?;
            write_lower_name(out, n)
        }
        RData::Mx {
            preference,
            exchange,
        } => {
            write!(out, "{sep}{preference} ")?;
            write_lower_name(out, exchange)
        }
        RData::Txt(parts) => {
            let Some(first) = parts.first() else {
                return Ok(());
            };
            let text = String::from_utf8_lossy(first);
            if text.is_empty() {
                return Ok(());
            }
            out.write_str(sep)?;
            match text.char_indices().nth(60) {
                Some((end, _)) => {
                    out.write_str(&text[..end])?;
                    out.write_char('…')
                }
                None => out.write_str(&text),
            }
        }
        RData::Soa(soa) => {
            out.write_str(sep)?;
            write_lower_name(out, &soa.mname)
        }
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            write!(out, "{sep}{priority} {weight} {port} ")?;
            write_lower_name(out, target)
        }
        _ => Ok(()),
    }
}

/// Length bytes of 1 to 63 followed by that many bytes, ending with the root label, 255 bytes at
/// most.
pub(crate) fn valid_wire_name(wire: &[u8]) -> bool {
    if wire.is_empty() || wire.len() > 255 {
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

/// A record cut out by its length, whatever it holds.
#[derive(Clone, Copy)]
pub(crate) struct Frame<'a>(&'a [u8]);

impl<'a> Frame<'a> {
    /// The record at the start of `bytes`, if its length fits.
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let len = u16::from_le_bytes(bytes.get(LEN..LEN + 2)?.try_into().ok()?) as usize;
        if !(HEADER_LEN..=MAX_RECORD).contains(&len) {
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

    /// The record, if all of it is well formed and this version knows its values.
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

/// A record checked when it was read, so its accessors cannot fail.
#[derive(Clone, Copy)]
pub(crate) struct RecordView<'a>(&'a [u8]);

impl<'a> RecordView<'a> {
    /// The record at the start of `bytes`, if all of it is well formed and this version knows its
    /// values.
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        Frame::parse(bytes)?.view()
    }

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

    /// None for a query that had no question.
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

    /// Empty for a query that had no question.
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

    /// The name's wire form in lower case, as the top lists key it.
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

    /// Bit `n` for each tag `n` below 32 the record has.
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

    /// Where the answer came from; cache hits carry a flag instead and read as `cache`, as the
    /// log has always shown them.
    pub(crate) fn upstream(&self) -> &'a str {
        match self.text(Tag::Upstream) {
            "" if self.flags() & flag::CACHE_HIT != 0 => "cache",
            upstream => upstream,
        }
    }

    /// Replaces `out` with the answers as text, empty when the record has none.
    pub(crate) fn answers_text(&self, out: &mut Vec<u8>) {
        out.clear();
        if let Some(value) = self.field(Tag::Answers) {
            let mut sink = Capped {
                out,
                left: MAX_TEXT * 4,
            };
            // A full sink ends the text early, which keeps what fitted.
            let _ = write_answers_text(&mut sink, value);
        } else if let Some(text) = self.field(Tag::AnswersText) {
            out.extend_from_slice(text);
        }
    }

    /// Empty when the record has no such field.
    pub(crate) fn text(&self, tag: Tag) -> &'a str {
        self.field(tag)
            .and_then(|value| std::str::from_utf8(value).ok())
            .unwrap_or("")
    }

    pub(crate) fn profile_by(&self) -> Option<ClientSource> {
        self.field(Tag::ProfileBy).and_then(profile_by)
    }

    /// 0 when unknown.
    pub(crate) fn response_size(&self) -> u16 {
        self.field(Tag::ResponseSize)
            .and_then(|value| value.try_into().ok())
            .map(u16::from_le_bytes)
            .unwrap_or(0)
    }
}

/// Masks the client of the record at the start of `bytes` in place, whatever else the record
/// holds. An address of a family this version does not know is cleared.
pub(crate) fn mask_client(bytes: &mut [u8], prefixes: AnonymizePrefixes) {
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

/// Gives the record at the start of `bytes` an action only a later version knows.
#[cfg(test)]
pub(crate) fn give_later_action(bytes: &mut [u8]) {
    bytes[ACTION] = Action::ALL.len() as u8;
}

/// Lower-case presentation form without the final dot, for matching search text. Labels go in as
/// they are, so a byte that is not ASCII stays as it was.
pub(crate) fn name_text(wire: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut at = 0;
    while let Some(&len) = wire.get(at) {
        if len == 0 {
            break;
        }
        let Some(label) = wire.get(at + 1..at + 1 + len as usize) else {
            break;
        };
        if !out.is_empty() {
            out.push(b'.');
        }
        out.extend(label.iter().map(u8::to_ascii_lowercase));
        at += 1 + len as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diag() -> EventDiag<'static> {
        EventDiag {
            rcode: Rcode::Code(3),
            reason: "FILTER_BLOCKED",
            rule: "||ads.example^",
            list: "ads",
            client_id: "laptop",
            flags: flag::CACHE_HIT | flag::RD,
            response_size: 512,
            ..Default::default()
        }
    }

    fn encode_one(name: &str, diag: &EventDiag<'_>) -> Vec<u8> {
        let name = Name::from_str(name).unwrap();
        let mut out = Vec::new();
        encode(
            &mut out,
            &Entry {
                ts_us: 1_700_000_000_123_456,
                latency_us: 321,
                transport: Transport::DoH,
                action: Action::Blocked,
                client: "2001:db8::7".parse().unwrap(),
                qname: Some(name.as_uncompressed_wire()),
                qtype: Some(RecordType::AAAA),
                stat: true,
                diag,
            },
        );
        out
    }

    #[test]
    fn a_record_keeps_the_client_entry_it_matched() {
        let diag = EventDiag {
            profile: Some(("Kids", ClientSource::Neighbor)),
            ..diag()
        };
        let mut bytes = encode_one("ads.example", &diag);
        let record = RecordView::parse(&bytes).unwrap();
        assert_eq!(
            (record.text(Tag::Profile), record.profile_by()),
            ("Kids", Some(ClientSource::Neighbor))
        );
        let found = |params: &str, record: &RecordView| {
            let (query, _) = crate::querylog::LogQuery::from_params(params).unwrap();
            query.matches(record, &mut Vec::new())
        };
        assert!(found("profile=Kids&profile_by=mac", &record));
        assert!(
            !found("profile=kids", &record),
            "항목 이름은 적은 그대로 찾아야 합니다"
        );
        assert!(!found("profile_by=addr", &record));
        assert!(
            found("q=KID", &record),
            "검색어는 질의가 맞은 정책 이름에서도 찾아야 합니다"
        );
        let unmatched = encode_one("ads.example", &self::diag());
        let unmatched = RecordView::parse(&unmatched).unwrap();
        assert!(!found("profile_by=mac", &unmatched));
        assert!(!found("q=KID", &unmatched));

        let by = [Tag::ProfileBy as u8, 1, 0, ClientSource::Neighbor.code()];
        let at = bytes.windows(4).position(|field| field == by).unwrap();
        bytes[at + 3] = 0;
        assert!(
            RecordView::parse(&bytes).is_none(),
            "모르는 출처를 담은 레코드는 읽지 않아야 합니다"
        );
    }

    #[test]
    fn a_full_record_keeps_the_whole_policy_and_what_matched_it() {
        let long = "u".repeat(MAX_TEXT);
        for fill in 0..=MAX_TEXT {
            let diag = EventDiag {
                stage: &long,
                upstream: &long[..fill],
                rule: &long,
                list: &long,
                profile: Some(("Kids", ClientSource::Neighbor)),
                ..diag()
            };
            let bytes = encode_one("ads.example", &diag);
            let record = RecordView::parse(&bytes).unwrap();
            assert_eq!(
                (record.text(Tag::Profile), record.profile_by()),
                ("Kids", Some(ClientSource::Neighbor)),
                "업스트림 {fill}바이트"
            );
        }

        let policy = "k".repeat(MAX_RECORD);
        let diag = EventDiag {
            profile: Some((policy.as_str(), ClientSource::Neighbor)),
            ..diag()
        };
        let bytes = encode_one("ads.example", &diag);
        let record = RecordView::parse(&bytes).unwrap();
        assert_eq!(
            (record.text(Tag::Profile), record.profile_by()),
            ("", None),
            "레코드에 다 들어가지 않는 정책 이름은 잘라 쓰지 않아야 합니다"
        );
    }

    #[test]
    fn a_record_reads_back_what_was_written() {
        let bytes = encode_one("Ads.Example", &diag());
        let record = RecordView::parse(&bytes).expect("방금 쓴 레코드를 읽지 못했다");
        assert_eq!(record.bytes().len(), bytes.len());
        assert_eq!(record.ts_us(), 1_700_000_000_123_456);
        assert_eq!(record.latency_us(), 321);
        assert_eq!(record.transport(), Transport::DoH);
        assert!(matches!(record.action(), Action::Blocked));
        assert_eq!(record.client(), "2001:db8::7".parse::<IpAddr>().unwrap());
        assert_eq!(record.qtype(), Some(RecordType::AAAA));
        assert_eq!(record.rcode().name(), "NXDOMAIN");
        assert_eq!(
            record.flags(),
            flag::STAT | flag::CACHE_HIT | flag::RD,
            "플래그가 그대로 남지 않았다"
        );
        assert_eq!(record.name().unwrap().to_string(), "Ads.Example.");
        assert_eq!(record.text(Tag::Reason), "FILTER_BLOCKED");
        assert_eq!(record.text(Tag::Rule), "||ads.example^");
        assert_eq!(record.text(Tag::List), "ads");
        assert_eq!(record.text(Tag::ClientId), "laptop");
        assert_eq!(
            record.text(Tag::Upstream),
            "",
            "없는 필드는 빈 값이어야 한다"
        );
        assert_eq!(record.response_size(), 512);
    }

    /// A response as it went out, with or without one answer.
    fn wire(truncated: bool, rcode: u16, answered: bool) -> Vec<u8> {
        let mut response = onetdns_proto::Message::default();
        response.header.response = true;
        response.header.truncated = truncated;
        response.header.rcode = rcode;
        if answered {
            response.answers.push(Record::new(
                Name::from_str("a.example").unwrap(),
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ));
        }
        response.try_encode().unwrap()
    }

    #[test]
    fn the_record_shows_the_response_the_client_got() {
        let answers = [Record::new(
            Name::from_str("a.example").unwrap(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )];
        let complete = |rcode: u16, sent: &[Vec<u8>]| {
            let before = EventDiag {
                rcode: Rcode::Code(rcode),
                answers: Answers::Records(&answers),
                response_size: 0,
                ..diag()
            };
            let mut bytes = encode_one("a.example", &before);
            let mut delivery = Delivery::default();
            for wire in sent {
                delivery.add(wire);
            }
            add_response(&mut bytes, &delivery);
            let record = RecordView::parse(&bytes).expect("고친 레코드를 읽지 못했다");
            assert_eq!(record.bytes().len(), bytes.len());
            assert_eq!(record.text(Tag::Rule), "||ads.example^");
            assert_eq!(
                usize::from(record.response_size()),
                sent.iter().map(Vec::len).sum::<usize>()
            );
            (
                record.rcode(),
                record.flags() & flag::TRUNCATED != 0,
                record.field(Tag::Answers).is_some(),
            )
        };
        let nxdomain = Rcode::Code(3);
        assert_eq!(
            complete(3, &[wire(false, 3, true)]),
            (nxdomain, false, true),
            "그대로 나간 응답"
        );
        assert_eq!(
            complete(3, &[wire(true, 3, false)]),
            (nxdomain, true, false),
            "잘려 나간 응답"
        );
        assert_eq!(
            complete(3, &[wire(false, 2, false)]),
            (Rcode::Code(2), false, false),
            "SERVFAIL 로 바뀌어 나간 응답"
        );
        assert_eq!(
            complete(3, &[]),
            (Rcode::Dropped, false, false),
            "나가지 못한 응답"
        );
        let transfer = [
            wire(false, 0, true),
            wire(false, 2, false),
            wire(false, 0, true),
        ];
        assert_eq!(
            complete(0, &transfer),
            (Rcode::Code(2), false, true),
            "메시지 하나가 SERVFAIL 로 바뀐 영역 전송"
        );
        assert_eq!(
            complete(23, &[wire(false, 7, true)]),
            (Rcode::Code(23), false, true),
            "헤더에는 확장 rcode 의 하위 4비트만 실린다"
        );
    }

    #[test]
    fn a_reader_skips_tags_it_does_not_know() {
        let mut bytes = encode_one("a.example", &diag());
        // A field a later version adds, between known ones.
        let at = HEADER_LEN + bytes[NAME_LEN] as usize;
        bytes.splice(at..at, [200u8, 3, 0, 1, 2, 3]);
        let len = bytes.len() as u16;
        bytes[LEN..LEN + 2].copy_from_slice(&len.to_le_bytes());
        let record = RecordView::parse(&bytes).expect("모르는 태그 때문에 레코드를 버렸다");
        assert_eq!(record.text(Tag::Reason), "FILTER_BLOCKED");
        assert_eq!(record.text(Tag::ClientId), "laptop");
    }

    #[test]
    fn a_record_holding_a_value_only_a_later_version_knows_is_carried_not_shown() {
        let encoded = encode_one("a.example", &diag());
        let prefixes = AnonymizePrefixes { v4: 24, v6: 48 };
        for (field, value) in [(ACTION, Action::ALL.len()), (TRANSPORT, Transport::COUNT)] {
            let mut bytes = encoded.clone();
            bytes[field] = value as u8;
            let frame = Frame::parse(&bytes).expect("모르는 값 때문에 레코드를 버렸다");
            assert_eq!(frame.bytes().len(), bytes.len());
            assert_eq!(frame.ts_us(), RecordView::parse(&encoded).unwrap().ts_us());
            assert!(
                frame.view().is_none(),
                "모르는 값을 가진 레코드를 보여 주었다"
            );
            mask_client(&mut bytes, prefixes);
            assert_ne!(
                bytes[CLIENT..HEADER_LEN],
                encoded[CLIENT..HEADER_LEN],
                "모르는 값을 가진 레코드의 주소를 가리지 않았다"
            );
        }

        let mut later_family = encoded.clone();
        later_family[FAMILY] = 0;
        let before = later_family.clone();
        mask_client(&mut later_family, prefixes);
        assert_eq!(
            later_family[CLIENT..HEADER_LEN],
            [0; 16],
            "모르는 주소 체계의 주소를 남겼다"
        );
        assert_eq!(later_family[..CLIENT], before[..CLIENT]);
        assert_eq!(later_family[HEADER_LEN..], before[HEADER_LEN..]);
    }

    #[test]
    fn malformed_bytes_are_refused_not_read() {
        let bytes = encode_one("a.example", &diag());
        for cut_at in 0..bytes.len() {
            assert!(
                RecordView::parse(&bytes[..cut_at]).is_none(),
                "{cut_at}바이트로 잘린 레코드를 받아들였다"
            );
        }
        let mut bad_name = bytes.clone();
        bad_name[HEADER_LEN] = 64;
        assert!(
            RecordView::parse(&bad_name).is_none(),
            "길이 64 레이블을 받아들였다"
        );
        let mut bad_text = bytes.clone();
        let at = HEADER_LEN + bytes[NAME_LEN] as usize + 3;
        bad_text[at] = 0xFF;
        assert!(
            RecordView::parse(&bad_text).is_none(),
            "UTF-8 이 아닌 텍스트를 받아들였다"
        );
        let mut bad_action = bytes;
        bad_action[ACTION] = 7;
        assert!(
            RecordView::parse(&bad_action).is_none(),
            "없는 동작을 받아들였다"
        );
    }

    #[test]
    fn long_fields_are_cut_and_the_record_stays_bounded() {
        let long = "é".repeat(5_000);
        let long_answers: Vec<Record> = (0..9)
            .map(|_| {
                Record::new(
                    Name::from_str("a.example").unwrap(),
                    60,
                    RData::Txt(vec![long.as_bytes().to_vec()]),
                )
            })
            .collect();
        let diag = EventDiag {
            reason: &long,
            stage: &long,
            detail: &long,
            upstream: &long,
            rule: &long,
            list: &long,
            client_id: &long,
            answers: Answers::Records(&long_answers),
            ..Default::default()
        };
        let bytes = encode_one("a.example", &diag);
        assert!(
            bytes.len() <= MAX_RECORD,
            "레코드가 {}바이트다",
            bytes.len()
        );
        let record = RecordView::parse(&bytes).expect("잘린 레코드가 깨졌다");
        assert!(record.text(Tag::Reason).len() <= MAX_TEXT);
        assert!(record.text(Tag::Reason).chars().all(|c| c == 'é'));
    }

    #[test]
    fn answers_are_summarized_straight_into_the_record() {
        let records: Vec<Record> = (1..=7)
            .map(|i| {
                Record::new(
                    Name::from_str("a.example").unwrap(),
                    60,
                    RData::A(Ipv4Addr::new(192, 0, 2, i)),
                )
            })
            .collect();
        let diag = EventDiag {
            answers: Answers::Records(&records),
            ..Default::default()
        };
        let bytes = encode_one("a.example", &diag);
        let record = RecordView::parse(&bytes).unwrap();
        let mut text = Vec::new();
        record.answers_text(&mut text);
        assert_eq!(
            std::str::from_utf8(&text).unwrap(),
            "A 192.0.2.1 · A 192.0.2.2 · A 192.0.2.3 · A 192.0.2.4 · A 192.0.2.5 · +2 more"
        );
    }

    #[test]
    /// The worker keeps bytes; read back, they say what the old text said for every type it showed.
    fn stored_answers_read_as_the_summary_did() {
        let name = |text: &str| Name::from_str(text).unwrap();
        let rdatas = [
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            RData::Aaaa("2001:db8::1".parse().unwrap()),
            RData::Cname(name("Target.Example")),
            RData::Mx {
                preference: 10,
                exchange: name("MX.example"),
            },
            RData::Srv {
                priority: 1,
                weight: 2,
                port: 443,
                target: name("svc.example"),
            },
            RData::Txt(vec!["x".repeat(70).into_bytes()]),
            RData::Txt(vec![Vec::new()]),
            RData::Ptr(name(".")),
            RData::Soa(Box::new(onetdns_proto::Soa {
                mname: name("ns1.Example"),
                rname: name("host.example"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum: 5,
            })),
            RData::Unknown(65_280, vec![1, 2, 3]),
        ];
        for rdata in rdatas {
            let records = [Record::new(name("a.example"), 60, rdata.clone())];
            let mut expected = String::new();
            write_rdata_summary(
                &mut expected,
                records.iter().map(|record| (record.rtype, &record.rdata)),
            )
            .unwrap();
            let mut encoded = Vec::new();
            encode_answers(&mut encoded, &records);
            let bytes = encode_one(
                "a.example",
                &EventDiag {
                    answers: Answers::Encoded(&encoded),
                    ..Default::default()
                },
            );
            let record = RecordView::parse(&bytes).expect("저장한 답을 읽지 못했다");
            let mut text = Vec::new();
            record.answers_text(&mut text);
            assert_eq!(std::str::from_utf8(&text).unwrap(), expected, "{rdata:?}");
        }
    }

    #[test]
    fn malformed_answers_are_refused() {
        let records = [Record::new(
            Name::from_str("a.example").unwrap(),
            60,
            RData::Cname(Name::from_str("b.example").unwrap()),
        )];
        let mut encoded = Vec::new();
        encode_answers(&mut encoded, &records);
        assert!(valid_answers(&encoded));
        let mut cut = encoded.clone();
        cut.pop();
        assert!(!valid_answers(&cut), "잘린 이름을 받아들였다");
        let mut wrong_type = encoded;
        wrong_type[2..4].copy_from_slice(&RecordType::A.0.to_le_bytes());
        assert!(
            !valid_answers(&wrong_type),
            "A인데 길이가 4가 아닌 값을 받아들였다"
        );
        assert!(!valid_answers(&[1]));
    }

    #[test]
    fn masking_rewrites_only_the_client() {
        let mut bytes = encode_one("a.example", &diag());
        let before = bytes.clone();
        mask_client(&mut bytes, AnonymizePrefixes { v4: 24, v6: 48 });
        let record = RecordView::parse(&bytes).unwrap();
        assert_eq!(record.client().to_string(), "2001:db8::");
        assert_eq!(bytes[..CLIENT], before[..CLIENT]);
        assert_eq!(bytes[CLIENT + 16..], before[CLIENT + 16..]);
    }

    #[test]
    fn name_text_is_lower_case_without_the_final_dot() {
        let name = Name::from_str("WWW.Example.COM").unwrap();
        let mut out = Vec::new();
        name_text(name.as_uncompressed_wire(), &mut out);
        assert_eq!(out, b"www.example.com");
    }
}
