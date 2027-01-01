use crate::edns::{Edns, OptionReader};
use crate::name::Name;
use crate::rdata::{DnsClass, Record, RecordType};
use crate::wire::{Reader, Writer, HEADER_LEN, MAX_DNS_WIRE_LEN};
use crate::ProtoError;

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

impl Question {
    pub fn new(name: Name, qtype: RecordType) -> Self {
        Self {
            name,
            qtype,
            qclass: DnsClass::IN,
        }
    }

    pub fn eq_ignore_case(&self, other: &Self) -> bool {
        self.qtype == other.qtype
            && self.qclass == other.qclass
            && self.name.eq_ignore_case(&other.name)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    /// RFC 9619: no message asks about more than one.
    pub question: Option<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
    pub edns: Option<Edns>,
}

fn refused(text: &str) -> ProtoError {
    ProtoError::Message(text.into())
}

fn count_of(entries: usize, of: &str) -> Result<u16, ProtoError> {
    u16::try_from(entries).map_err(|_| ProtoError::Message(format!("More than 65,535 DNS {of}")))
}

#[derive(Clone, Copy)]
enum OptAs {
    Held,
    Offering(u16),
    Omitted,
}

#[derive(Clone, Copy)]
struct Above<'a> {
    name: Option<&'a Name>,
    at: usize,
}

fn read_records(
    r: &mut Reader,
    count: usize,
    above: Above<'_>,
    empty_rdata_classes: &[u16],
    mut read_opt: impl FnMut(&mut Reader, &Name, &[Record]) -> Result<(), ProtoError>,
) -> Result<Vec<Record>, ProtoError> {
    let mut records: Vec<Record> = Vec::new();
    let mut at = above.at;
    for left in (1..=count).rev() {
        let name = records.last().map(|record| &record.name).or(above.name);
        let (name, starts) = Name::parse_below(r, name.map(|name| (name, at)))?;
        if r.skip(&RecordType::OPT.0.to_be_bytes()) {
            read_opt(r, &name, &records)?;
            continue;
        }
        if records.is_empty() {
            records.reserve_exact(left.min(64));
        }
        at = starts;
        records.push(Record::parse_after_name(r, name, empty_rdata_classes)?);
    }
    Ok(records)
}

impl Message {
    pub fn parse(buf: &[u8]) -> Result<Message, ProtoError> {
        Self::parse_about(buf, None)
    }

    /// A question spelled like `asked` shares its allocation.
    pub fn parse_about(buf: &[u8], asked: Option<&Name>) -> Result<Message, ProtoError> {
        if buf.len() > MAX_DNS_WIRE_LEN {
            return Err(refused("DNS message exceeds the 65,535-byte wire limit"));
        }
        let mut r = Reader::new(buf);
        let id = r.u16()?;
        let flags = r.u16()?;
        let [qd, an, ns, ar] = [r.u16()?, r.u16()?, r.u16()?, r.u16()?].map(usize::from);
        let mut header = Header::from_flags(id, flags);

        if (an + ns + ar) * MIN_RECORD_LEN > r.remaining() {
            return Err(refused("DNS section counts exceed the message length"));
        }
        let mut above = Above {
            name: None,
            at: r.pos,
        };
        let question = Self::read_question(&mut r, qd, asked)?;
        above.name = question.as_ref().map(|question| &question.name);

        // RFC 2136: a prerequisite of class NONE or ANY and a deletion of class ANY have no RDATA.
        let (prerequisites, updates): (&[u16], &[u16]) = if header.opcode == 5 && !header.response {
            (&[254, 255], &[255])
        } else {
            (&[], &[])
        };
        let misplaced = |_: &mut Reader, _: &Name, _: &[Record]| {
            Err(refused(
                "OPT record is only allowed in the Additional section",
            ))
        };
        let answers = read_records(&mut r, an, above, prerequisites, misplaced)?;
        let authorities = read_records(&mut r, ns, above, updates, misplaced)?;
        let mut edns = None;
        let additionals = read_records(&mut r, ar, above, &[], |r, owner, before| {
            if !owner.is_root() {
                return Err(refused("OPT owner must be root"));
            }
            if before.last().is_some_and(Record::is_signature) {
                return Err(refused("A TSIG record must come last"));
            }
            let (read, rcode) = Edns::parse_after_type(r)?;
            if edns.replace(read).is_some() {
                return Err(refused("A DNS message can have only one OPT record"));
            }
            header.rcode |= rcode;
            Ok(())
        })?;
        if r.remaining() != 0 {
            return Err(refused("Unparsed bytes after the DNS message"));
        }

        Ok(Message {
            header,
            question,
            answers,
            authorities,
            additionals,
            edns,
        })
    }

    fn read_question(
        r: &mut Reader,
        count: usize,
        asked: Option<&Name>,
    ) -> Result<Option<Question>, ProtoError> {
        match count {
            0 => return Ok(None),
            1 => {}
            _ => return Err(refused("A DNS message can have only one question")),
        }
        let name = match asked {
            Some(asked) if r.skip(asked.as_uncompressed_wire()) => asked.clone(),
            _ => Name::parse(r)?,
        };
        Ok(Some(Question {
            name,
            qtype: RecordType(r.u16()?),
            qclass: DnsClass(r.u16()?),
        }))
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
        let qd = usize::from(r.u16().ok()?);
        r.bytes(6).ok()?;
        let mut header = Header::from_flags(id, flags);
        if !header.response {
            return None;
        }
        header.truncated = true;
        Some(Message {
            header,
            question: Some(Self::read_question(&mut r, qd, None).ok()??),
            ..Message::default()
        })
    }

    pub fn try_encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = Writer::new();
        self.encode_into(&mut w, OptAs::Held)?;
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

    fn encode_into(&self, w: &mut Writer, opt_as: OptAs) -> Result<(), ProtoError> {
        if !w.buf.is_empty() || !w.names.is_empty() || w.is_failed() {
            return Err(refused(
                "Encoding a DNS message in place needs an empty output buffer",
            ));
        }
        let rcode = self.header.rcode;
        if self.header.opcode > 0x0f {
            return Err(refused("DNS opcode does not fit in 4 bits"));
        }
        if rcode > 0x0fff {
            return Err(refused("DNS rcode does not fit in 12 bits"));
        }
        let made = Edns::default();
        let edns = match (&self.edns, opt_as) {
            (_, OptAs::Omitted) => None,
            (None, _) => (rcode > 0x0f).then_some(&made),
            (held, _) => held.as_ref(),
        };
        let counts = [
            usize::from(self.question.is_some()),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len() + usize::from(edns.is_some()),
        ];
        w.push_array(self.head(counts)?);
        if let Some(question) = &self.question {
            question.name.encode(w);
            w.push_u32(u32::from(question.qtype.0) << 16 | u32::from(question.qclass.0));
        }
        let signed = self.additionals.last().is_some_and(Record::is_signature);
        let before_opt = self.additionals.len() - usize::from(signed);
        let (additionals, signature) = self.additionals.split_at(before_opt);
        for record in (self.answers.iter().chain(&self.authorities)).chain(additionals) {
            record.encode_checked(w)?;
        }
        if let Some(edns) = edns {
            let udp_payload = match opt_as {
                OptAs::Offering(udp_size) => udp_size,
                OptAs::Held | OptAs::Omitted => edns.udp_payload,
            };
            edns.encode(udp_payload, rcode, w);
        }
        for record in signature {
            record.encode_checked(w)?;
        }
        w.check()
    }

    fn head(&self, counts: [usize; 4]) -> Result<[u8; HEADER_LEN], ProtoError> {
        let [questions, answers, authorities, additionals] = counts;
        let fields = [
            self.header.id,
            self.header.flags(),
            count_of(questions, "questions")?,
            count_of(answers, "answer records")?,
            count_of(authorities, "authority records")?,
            count_of(additionals, "additional records")?,
        ];
        let mut head = [0; HEADER_LEN];
        for (bytes, field) in head.as_chunks_mut().0.iter_mut().zip(fields) {
            *bytes = field.to_be_bytes();
        }
        Ok(head)
    }

    pub fn query(id: u16, name: Name, qtype: RecordType) -> Message {
        Message {
            header: Header {
                id,
                recursion_desired: true,
                ..Default::default()
            },
            question: Some(Question::new(name, qtype)),
            ..Default::default()
        }
    }

    pub fn asked(&self) -> &Question {
        self.question.as_ref().expect("the message has a question")
    }

    pub fn udp_size(&self) -> Option<u16> {
        self.edns.as_ref().map(|edns| edns.udp_payload)
    }

    pub fn dnssec_ok(&self) -> bool {
        self.edns.as_ref().is_some_and(|edns| edns.dnssec_ok)
    }

    pub fn options(&self) -> OptionReader<'_> {
        let options = self.edns.as_ref().map(|edns| edns.options.as_bytes());
        OptionReader::new(options.unwrap_or_default())
    }

    pub fn option(&self, code: u16) -> Option<&[u8]> {
        self.edns.as_ref()?.options.get(code)
    }

    pub fn footprint(&self) -> usize {
        let asked = self.question.as_ref().map(|question| &question.name);
        let records = [&self.answers, &self.authorities, &self.additionals]
            .into_iter()
            .map(|section| Record::footprint_with_spare(section, asked));
        let options = self.edns.as_ref().map(|edns| edns.options.heap_bytes());
        std::mem::size_of::<Self>()
            + asked.map_or(0, Name::heap_bytes)
            + records.sum::<usize>()
            + options.unwrap_or(0)
    }
}

#[cfg(test)]
#[path = "../tests/unit/message.rs"]
mod tests;
