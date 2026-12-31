use crate::name::Name;
use crate::rdata::{DnsClass, Record, RecordType};
use crate::wire::{Reader, Writer, MAX_DNS_WIRE_LEN};
use crate::ProtoError;

const HEADER_LEN: usize = 12;
/// The root name, type, and class.
const MIN_QUESTION_LEN: usize = 5;
/// The root owner, type, class, TTL, and the length of an empty RDATA.
const MIN_RECORD_LEN: usize = 11;

pub const MAX_RESPONSE_RECORDS: usize =
    (MAX_DNS_WIRE_LEN - HEADER_LEN - MIN_QUESTION_LEN) / MIN_RECORD_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseCode(pub u16);

#[allow(non_upper_case_globals)]
impl ResponseCode {
    pub const NoError: ResponseCode = ResponseCode(0);
    pub const FormErr: ResponseCode = ResponseCode(1);
    pub const ServFail: ResponseCode = ResponseCode(2);
    pub const NXDomain: ResponseCode = ResponseCode(3);
    pub const NotImp: ResponseCode = ResponseCode(4);
    pub const Refused: ResponseCode = ResponseCode(5);
    pub const YXDomain: ResponseCode = ResponseCode(6);
    pub const BadVers: ResponseCode = ResponseCode(16);
    pub const BadCookie: ResponseCode = ResponseCode(23);
}

#[derive(Debug, Clone, Default)]
pub struct Header {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub authentic_data: bool,
    pub checking_disabled: bool,
    pub rcode: u16,
}

impl Header {
    pub fn flags(&self) -> u16 {
        let mut f = 0u16;
        if self.response {
            f |= 0x8000;
        }
        f |= ((self.opcode as u16) & 0xF) << 11;
        if self.authoritative {
            f |= 0x0400;
        }
        if self.truncated {
            f |= 0x0200;
        }
        if self.recursion_desired {
            f |= 0x0100;
        }
        if self.recursion_available {
            f |= 0x0080;
        }
        if self.authentic_data {
            f |= 0x0020;
        }
        if self.checking_disabled {
            f |= 0x0010;
        }
        f |= self.rcode & 0xF;
        f
    }

    fn from_flags(id: u16, f: u16) -> Self {
        Self {
            id,
            response: f & 0x8000 != 0,
            opcode: ((f >> 11) & 0xF) as u8,
            authoritative: f & 0x0400 != 0,
            truncated: f & 0x0200 != 0,
            recursion_desired: f & 0x0100 != 0,
            recursion_available: f & 0x0080 != 0,
            authentic_data: f & 0x0020 != 0,
            checking_disabled: f & 0x0010 != 0,
            rcode: f & 0xF,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: RecordType,
    pub qclass: DnsClass,
}

#[derive(Debug, Clone, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

#[derive(Clone, Copy)]
enum OptAs {
    Held,
    Offering(u16),
    Omitted,
}

impl Message {
    pub fn parse(buf: &[u8]) -> Result<Message, ProtoError> {
        Self::parse_about(buf, None)
    }

    /// A question spelled like `asked` shares its allocation.
    pub fn parse_about(buf: &[u8], asked: Option<&Name>) -> Result<Message, ProtoError> {
        if buf.len() > MAX_DNS_WIRE_LEN {
            return Err(ProtoError::Message(
                "DNS message exceeds the 65,535-byte wire limit".into(),
            ));
        }
        let mut r = Reader::new(buf);
        let id = r.u16()?;
        let flags = r.u16()?;
        let qd = r.u16()? as usize;
        let an = r.u16()? as usize;
        let ns = r.u16()? as usize;
        let ar = r.u16()? as usize;
        let mut header = Header::from_flags(id, flags);

        let remaining = r.remaining();
        if qd.saturating_mul(MIN_QUESTION_LEN) > remaining
            || an
                .saturating_add(ns)
                .saturating_add(ar)
                .saturating_mul(MIN_RECORD_LEN)
                > remaining
        {
            return Err(ProtoError::Message(
                "DNS section counts exceed the message length".into(),
            ));
        }

        let mut questions: Vec<Question> = Vec::with_capacity(qd.min(64));
        let mut question_at = 0;
        for _ in 0..qd {
            question_at = r.pos;
            let name = match asked {
                Some(asked) if r.skip(asked.as_uncompressed_wire()) => asked.clone(),
                _ => Name::parse(&mut r)?,
            };
            let qtype = RecordType(r.u16()?);
            let qclass = DnsClass(r.u16()?);
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        let asked = questions.last().map(|question| &question.name);
        let read_n = |r: &mut Reader, n: usize, empty_rdata_classes: &[u16]| {
            let mut records: Vec<Record> = Vec::with_capacity(n.min(64));
            let mut at = question_at;
            for _ in 0..n {
                let above = records.last().map(|record| &record.name).or(asked);
                let (name, starts) = Name::parse_below(r, above.map(|above| (above, at)))?;
                at = starts;
                records.push(Record::parse_after_name(r, name, empty_rdata_classes)?);
            }
            Ok::<_, ProtoError>(records)
        };
        // RFC 2136: a prerequisite of class NONE or ANY and a deletion of class ANY have no RDATA.
        let (prerequisites, updates): (&[u16], &[u16]) = if header.opcode == 5 && !header.response {
            (&[254, 255], &[255])
        } else {
            (&[], &[])
        };
        let answers = read_n(&mut r, an, prerequisites)?;
        let authorities = read_n(&mut r, ns, updates)?;
        if answers
            .iter()
            .chain(&authorities)
            .any(|record| record.rtype == RecordType::OPT)
        {
            return Err(ProtoError::Message(
                "OPT record is only allowed in the Additional section".into(),
            ));
        }
        let additionals = read_n(&mut r, ar, &[])?;
        if r.remaining() != 0 {
            return Err(ProtoError::Message(
                "Unparsed bytes after the DNS message".into(),
            ));
        }

        let mut opts = additionals
            .iter()
            .filter(|record| record.rtype == RecordType::OPT);
        if let Some(opt) = opts.next() {
            if opts.next().is_some() {
                return Err(ProtoError::Message(
                    "A DNS message can have only one OPT record".into(),
                ));
            }
            let extended_rcode = Edns::validate_record(opt)?;
            header.rcode |= u16::from(extended_rcode) << 4;
        }

        Ok(Message {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// Some ISP proxies cut replies at 512 bytes without setting TC.
    pub fn parse_udp_reply(buf: &[u8], asked: Option<&Name>) -> Option<Message> {
        match Message::parse_about(buf, asked) {
            Ok(message) => Some(message),
            Err(ProtoError::Eof) => Message::cut_reply(buf),
            Err(_) => None,
        }
    }

    fn cut_reply(buf: &[u8]) -> Option<Message> {
        let mut r = Reader::new(buf);
        let id = r.u16().ok()?;
        let flags = r.u16().ok()?;
        let qd = r.u16().ok()? as usize;
        for _ in 0..3 {
            r.u16().ok()?;
        }
        let mut header = Header::from_flags(id, flags);
        if !header.response || qd == 0 || qd.saturating_mul(5) > r.remaining() {
            return None;
        }
        let mut questions = Vec::with_capacity(qd.min(64));
        for _ in 0..qd {
            let name = Name::parse(&mut r).ok()?;
            let qtype = RecordType(r.u16().ok()?);
            let qclass = DnsClass(r.u16().ok()?);
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        header.truncated = true;
        Some(Message {
            header,
            questions,
            ..Message::default()
        })
    }

    pub fn try_encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = Writer::new();
        self.encode_checked_into(&mut w, OptAs::Held)?;
        w.finish()
    }

    pub fn try_encode_into(&self, w: &mut Writer) -> Result<(), ProtoError> {
        self.encode_into(w, OptAs::Held)
    }

    pub fn try_encode_query_into(&self, w: &mut Writer, udp_size: u16) -> Result<(), ProtoError> {
        self.encode_into(w, OptAs::Offering(udp_size))
    }

    /// An OPT belongs to one hop, so an answer kept for others leaves it out.
    pub fn try_encode_without_opt_into(&self, w: &mut Writer) -> Result<(), ProtoError> {
        self.encode_into(w, OptAs::Omitted)
    }

    fn encode_into(&self, w: &mut Writer, opt: OptAs) -> Result<(), ProtoError> {
        if !w.buf.is_empty() || !w.names.is_empty() || w.is_failed() {
            return Err(ProtoError::Message(
                "Encoding a DNS message in place needs an empty output buffer".into(),
            ));
        }
        self.encode_checked_into(w, opt)
    }

    #[expect(clippy::too_many_lines)]
    fn encode_checked_into(&self, w: &mut Writer, opt_as: OptAs) -> Result<(), ProtoError> {
        if self.header.opcode > 0x0f {
            return Err(ProtoError::Message(
                "DNS opcode does not fit in 4 bits".into(),
            ));
        }
        if self.header.rcode > 0x0fff {
            return Err(ProtoError::Message(
                "DNS rcode does not fit in 12 bits".into(),
            ));
        }
        let qd = u16::try_from(self.questions.len())
            .map_err(|_| ProtoError::Message("More than 65,535 DNS questions".into()))?;
        let an = u16::try_from(self.answers.len())
            .map_err(|_| ProtoError::Message("More than 65,535 DNS answer records".into()))?;
        let ns = u16::try_from(self.authorities.len())
            .map_err(|_| ProtoError::Message("More than 65,535 DNS authority records".into()))?;
        let opt_count = self
            .additionals
            .iter()
            .filter(|record| record.rtype == RecordType::OPT)
            .count();
        if opt_count > 1 {
            return Err(ProtoError::Message(
                "A DNS message can have only one OPT record".into(),
            ));
        }
        if self
            .answers
            .iter()
            .chain(&self.authorities)
            .any(|record| record.rtype == RecordType::OPT)
        {
            return Err(ProtoError::Message(
                "OPT record is only allowed in the Additional section".into(),
            ));
        }
        for record in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            if record.rtype != record.rdata.record_type() {
                return Err(ProtoError::Message(format!(
                    "DNS record TYPE {} does not match RDATA TYPE {}",
                    record.rtype.0,
                    record.rdata.record_type().0
                )));
            }
            record.rdata.validate()?;
        }
        if let Some(opt) = self
            .additionals
            .iter()
            .find(|record| record.rtype == RecordType::OPT)
        {
            if !opt.name.is_root() {
                return Err(ProtoError::Message("OPT owner must be root".into()));
            }
            Edns::validate_record(opt)?;
        }
        let omitted = matches!(opt_as, OptAs::Omitted);
        let needs_synthetic_opt = self.header.rcode > 0x0f && opt_count == 0 && !omitted;
        let left = if omitted { opt_count } else { 0 };
        let ar_len = self.additionals.len() - left + usize::from(needs_synthetic_opt);
        let ar = u16::try_from(ar_len)
            .map_err(|_| ProtoError::Message("More than 65,535 DNS additional records".into()))?;

        let mut header = [0; 12];
        let fields = [self.header.id, self.header.flags(), qd, an, ns, ar];
        for (bytes, field) in header.as_chunks_mut().0.iter_mut().zip(fields) {
            *bytes = field.to_be_bytes();
        }
        w.push_array(header);
        Self::stop_on_writer_error(w)?;
        for q in &self.questions {
            q.name.encode(w);
            w.push_u32(u32::from(q.qtype.0) << 16 | u32::from(q.qclass.0));
            Self::stop_on_writer_error(w)?;
        }
        for record in &self.answers {
            record.encode(w);
            Self::stop_on_writer_error(w)?;
        }
        for record in &self.authorities {
            record.encode(w);
            Self::stop_on_writer_error(w)?;
        }
        for record in &self.additionals {
            if record.rtype == RecordType::OPT {
                let udp_size = match opt_as {
                    OptAs::Held => record.class.0,
                    OptAs::Offering(udp_size) => udp_size,
                    OptAs::Omitted => continue,
                };
                let ttl = (record.ttl & 0x00ff_ffff)
                    | (u32::from(((self.header.rcode >> 4) & 0xff) as u8) << 24);
                record.encode_as(w, udp_size, ttl);
            } else {
                record.encode(w);
            }
            Self::stop_on_writer_error(w)?;
        }
        if needs_synthetic_opt {
            let mut edns = Edns::default();
            edns.extended_rcode = ((self.header.rcode >> 4) & 0xff) as u8;
            edns.try_to_record()?.encode(w);
            Self::stop_on_writer_error(w)?;
        }
        Ok(())
    }

    fn stop_on_writer_error(w: &Writer) -> Result<(), ProtoError> {
        match w.error() {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    pub fn query(id: u16, name: Name, qtype: RecordType) -> Message {
        Message {
            header: Header {
                id,
                recursion_desired: true,
                ..Default::default()
            },
            questions: vec![Question {
                name,
                qtype,
                qclass: DnsClass::IN,
            }],
            ..Default::default()
        }
    }

    pub fn opt(&self) -> Option<&Record> {
        self.additionals.iter().find(|r| r.rtype == RecordType::OPT)
    }

    pub fn udp_size(&self) -> Option<u16> {
        self.opt().map(|opt| opt.class.0)
    }

    pub fn dnssec_ok(&self) -> bool {
        self.opt().is_some_and(|opt| opt.ttl & 0x0000_8000 != 0)
    }

    pub fn footprint(&self) -> usize {
        let questions = self
            .questions
            .iter()
            .map(|question| std::mem::size_of::<Question>() + question.name.heap_bytes());
        let asked = self.questions.last().map(|question| &question.name);
        let records = [&self.answers, &self.authorities, &self.additionals]
            .into_iter()
            .map(|section| Record::footprint_with_spare(section, asked));
        std::mem::size_of::<Self>() + questions.sum::<usize>() + records.sum::<usize>()
    }

    pub fn requested_padding(&self) -> bool {
        self.opt()
            .and_then(Edns::from_record)
            .map(|e| e.has_option(EDNS_PADDING))
            .unwrap_or(false)
    }

    pub fn pad_to(&mut self, block: usize) -> Result<(), ProtoError> {
        if block == 0 {
            return Ok(());
        }
        let Some(idx) = self
            .additionals
            .iter()
            .position(|r| r.rtype == RecordType::OPT)
        else {
            return Ok(());
        };
        let mut edns = Edns::try_from_record(&self.additionals[idx])?;

        edns.options.retain(|(c, _)| *c != EDNS_PADDING);
        self.additionals[idx] = edns.try_to_record()?;
        let base = self.try_encode()?.len();

        let pad_len = (block - ((base + 4) % block)) % block;
        edns.options.push((EDNS_PADDING, vec![0u8; pad_len]));
        self.additionals[idx] = edns.try_to_record()?;
        Ok(())
    }

    pub fn set_client_subnet(&mut self, option: Vec<u8>) -> Result<(), ProtoError> {
        match self
            .additionals
            .iter()
            .position(|r| r.rtype == RecordType::OPT)
        {
            Some(idx) => {
                let mut edns = Edns::try_from_record(&self.additionals[idx])?;
                edns.set_client_subnet(option);
                self.additionals[idx] = edns.try_to_record()?;
            }
            None => {
                let mut edns = Edns::default();
                edns.set_client_subnet(option);
                self.additionals.push(edns.try_to_record()?);
            }
        }
        Ok(())
    }
}

pub const EDE_OPTION: u16 = 15;

pub const EDNS_TCP_KEEPALIVE: u16 = 11;

pub const EDNS_CLIENT_SUBNET: u16 = 8;

pub const EDNS_PADDING: u16 = 12;

/// What dnsmasq `--add-mac` sends, under a code RFC 6891 leaves for local use.
pub const EDNS_CLIENT_MAC: u16 = 65001;

struct EdnsOptions<'a> {
    raw: &'a [u8],
}

impl<'a> Iterator for EdnsOptions<'a> {
    type Item = Result<(u16, &'a [u8]), ProtoError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.raw.is_empty() {
            return None;
        }
        let Some((&[c0, c1, l0, l1], rest)) = std::mem::take(&mut self.raw).split_first_chunk()
        else {
            return Some(Err(ProtoError::Message(
                "EDNS option header is truncated".into(),
            )));
        };
        let Some((data, rest)) = rest.split_at_checked(usize::from(u16::from_be_bytes([l0, l1])))
        else {
            return Some(Err(ProtoError::Message(
                "EDNS option data is truncated".into(),
            )));
        };
        self.raw = rest;
        Some(Ok((u16::from_be_bytes([c0, c1]), data)))
    }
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

#[derive(Debug, Clone)]
pub struct Edns {
    pub udp_payload: u16,
    pub extended_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    pub options: Vec<(u16, Vec<u8>)>,
}

/// No IPv6 path fragments the minimum MTU, less the IPv6 and UDP headers.
pub const UNFRAGMENTED_UDP_PAYLOAD: u16 = 1280 - 40 - 8;

impl Default for Edns {
    fn default() -> Self {
        Self {
            udp_payload: UNFRAGMENTED_UDP_PAYLOAD,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            options: vec![],
        }
    }
}

impl Edns {
    fn record_parts(rec: &Record) -> Result<(u32, &[u8]), ProtoError> {
        if rec.rtype != RecordType::OPT {
            return Err(ProtoError::Message("Not an OPT record".into()));
        }
        if !rec.name.is_root() {
            return Err(ProtoError::Message("OPT owner must be root".into()));
        }
        match &rec.rdata {
            crate::rdata::RData::Unknown(_, raw) => Ok((rec.ttl, raw)),
            _ => Err(ProtoError::Message("Invalid OPT RDATA".into())),
        }
    }

    fn validate_record(rec: &Record) -> Result<u8, ProtoError> {
        let (ttl, raw) = Self::record_parts(rec)?;
        for option in (EdnsOptions { raw }) {
            option?;
        }
        Ok(((ttl >> 24) & 0xff) as u8)
    }

    pub fn options_in(rec: &Record) -> impl Iterator<Item = (u16, &[u8])> + '_ {
        let raw = Self::record_parts(rec).map_or(&[][..], |(_, raw)| raw);
        EdnsOptions { raw }.map_while(Result::ok)
    }

    pub fn try_from_record(rec: &Record) -> Result<Edns, ProtoError> {
        let (ttl, raw) = Self::record_parts(rec)?;
        let options = EdnsOptions { raw }
            .map(|option| option.map(|(code, data)| (code, data.to_vec())))
            .collect::<Result<_, _>>()?;
        Ok(Edns {
            udp_payload: rec.class.0,
            extended_rcode: ((ttl >> 24) & 0xff) as u8,
            version: ((ttl >> 16) & 0xff) as u8,
            dnssec_ok: (ttl & 0x0000_8000) != 0,
            options,
        })
    }

    pub fn from_record(rec: &Record) -> Option<Edns> {
        Self::try_from_record(rec).ok()
    }

    pub fn push_ede(&mut self, info_code: u16, extra_text: &str) {
        let mut data = info_code.to_be_bytes().to_vec();
        data.extend_from_slice(extra_text.as_bytes());
        self.options.push((EDE_OPTION, data));
    }

    pub fn has_option(&self, code: u16) -> bool {
        self.options.iter().any(|(c, _)| *c == code)
    }

    pub fn set_tcp_keepalive(&mut self, timeout_100ms: u16) {
        self.options.retain(|(c, _)| *c != EDNS_TCP_KEEPALIVE);
        self.options
            .push((EDNS_TCP_KEEPALIVE, timeout_100ms.to_be_bytes().to_vec()));
    }

    pub fn set_client_subnet(&mut self, option: Vec<u8>) {
        self.options.retain(|(c, _)| *c != EDNS_CLIENT_SUBNET);
        self.options.push((EDNS_CLIENT_SUBNET, option));
    }

    pub fn client_subnet(&self) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(c, _)| *c == EDNS_CLIENT_SUBNET)
            .map(|(_, data)| data.as_slice())
    }

    pub fn ede(&self) -> Option<(u16, String)> {
        self.options
            .iter()
            .find(|(c, _)| *c == EDE_OPTION)
            .map(|(_, d)| {
                let code = if d.len() >= 2 {
                    u16::from_be_bytes([d[0], d[1]])
                } else {
                    0
                };
                let text = String::from_utf8_lossy(d.get(2..).unwrap_or(&[])).into_owned();
                (code, text)
            })
    }

    pub fn try_to_record(&self) -> Result<Record, ProtoError> {
        let mut raw = Vec::new();
        for (code, data) in &self.options {
            let len = u16::try_from(data.len()).map_err(|_| {
                ProtoError::Message(format!("EDNS option {code} exceeds 65,535 bytes"))
            })?;
            let next = raw
                .len()
                .checked_add(4)
                .and_then(|value| value.checked_add(data.len()))
                .ok_or_else(|| ProtoError::Message("EDNS option length overflowed".into()))?;
            if next > u16::MAX as usize {
                return Err(ProtoError::Message(
                    "EDNS options exceed 65,535 bytes in total".into(),
                ));
            }
            raw.extend_from_slice(&code.to_be_bytes());
            raw.extend_from_slice(&len.to_be_bytes());
            raw.extend_from_slice(data);
        }
        let ttl = (u32::from(self.extended_rcode) << 24)
            | ((self.version as u32) << 16)
            | if self.dnssec_ok { 0x0000_8000 } else { 0 };
        Ok(Record {
            name: Name::root(),
            rtype: RecordType::OPT,
            class: DnsClass(self.udp_payload),
            ttl,
            rdata: crate::rdata::RData::Unknown(RecordType::OPT.0, raw),
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/message.rs"]
mod tests;
