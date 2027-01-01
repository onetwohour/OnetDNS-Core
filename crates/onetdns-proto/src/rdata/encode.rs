use super::{obsolete, validate_svcb_params, DnsClass, RData, Record, RecordType};
use crate::labels::split_name;
use crate::name::Name;
use crate::wire::Writer;
use crate::ProtoError;

#[derive(Clone, Copy)]
enum NameForm {
    /// RFC 3597 lets only the types of RFC 1035 compress their names.
    Compressed,
    /// RFC 4034 and RFC 3597 list the types whose names are signed in lower case.
    Lowered,
    Kept,
}

trait Parts {
    fn bytes(&mut self, bytes: &[u8]);

    fn name(&mut self, name: &Name, form: NameForm);

    fn char_string(&mut self, text: &[u8]) {
        self.bytes(&[text.len() as u8]);
        self.bytes(text);
    }
}

impl Parts for Writer {
    fn bytes(&mut self, bytes: &[u8]) {
        self.push_bytes(bytes);
    }

    fn name(&mut self, name: &Name, form: NameForm) {
        match form {
            NameForm::Compressed => name.encode(self),
            NameForm::Lowered | NameForm::Kept => self.push_bytes(name.as_uncompressed_wire()),
        }
    }
}

struct Canonical<'a>(&'a mut Vec<u8>);

impl Parts for Canonical<'_> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn name(&mut self, name: &Name, form: NameForm) {
        match form {
            NameForm::Compressed | NameForm::Lowered => name.push_canonical_key(self.0),
            NameForm::Kept => self.bytes(name.as_uncompressed_wire()),
        }
    }
}

struct Uncompressed<F>(F);

impl<F: FnMut(&[u8])> Parts for Uncompressed<F> {
    fn bytes(&mut self, bytes: &[u8]) {
        (self.0)(bytes);
    }

    fn name(&mut self, name: &Name, _: NameForm) {
        (self.0)(name.as_uncompressed_wire());
    }
}

impl RData {
    fn write_to(&self, out: &mut impl Parts) {
        use NameForm::{Compressed, Kept, Lowered};
        match self {
            RData::A(ip) => out.bytes(&ip.octets()),
            RData::Aaaa(ip) => out.bytes(&ip.octets()),
            RData::Ns(name) | RData::Cname(name) | RData::Ptr(name) => out.name(name, Compressed),
            RData::Dname(name) => out.name(name, Lowered),
            RData::Mx {
                preference,
                exchange,
            } => {
                out.bytes(&preference.to_be_bytes());
                out.name(exchange, Compressed);
            }
            RData::Txt(strings) => strings.iter().for_each(|text| out.char_string(text)),
            RData::Soa(soa) => {
                out.name(&soa.mname, Compressed);
                out.name(&soa.rname, Compressed);
                for number in [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum] {
                    out.bytes(&number.to_be_bytes());
                }
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                for number in [priority, weight, port] {
                    out.bytes(&number.to_be_bytes());
                }
                out.name(target, Lowered);
            }
            RData::Caa { flags, tag, value } => {
                out.bytes(&[*flags]);
                out.char_string(tag);
                out.bytes(value);
            }
            RData::Tlsa {
                usage,
                selector,
                matching,
                data,
            } => {
                out.bytes(&[*usage, *selector, *matching]);
                out.bytes(data);
            }
            RData::Sshfp {
                algorithm,
                fp_type,
                fingerprint,
            } => {
                out.bytes(&[*algorithm, *fp_type]);
                out.bytes(fingerprint);
            }
            RData::Naptr(naptr) => {
                out.bytes(&naptr.order.to_be_bytes());
                out.bytes(&naptr.preference.to_be_bytes());
                for text in [&naptr.flags, &naptr.services, &naptr.regexp] {
                    out.char_string(text);
                }
                out.name(&naptr.replacement, Lowered);
            }
            RData::Uri {
                priority,
                weight,
                target,
            } => {
                out.bytes(&priority.to_be_bytes());
                out.bytes(&weight.to_be_bytes());
                out.bytes(target);
            }
            RData::Svcb {
                priority,
                target,
                params,
            }
            | RData::Https {
                priority,
                target,
                params,
            } => {
                out.bytes(&priority.to_be_bytes());
                out.name(target, Kept);
                for (key, value) in params {
                    out.bytes(&key.to_be_bytes());
                    out.bytes(&(value.len() as u16).to_be_bytes());
                    out.bytes(value);
                }
            }
            RData::Unknown(_, bytes) => out.bytes(bytes),
        }
    }

    pub fn validate(&self) -> Result<(), ProtoError> {
        let fits = |texts: &[&[u8]]| texts.iter().all(|text| text.len() <= usize::from(u8::MAX));
        let strings_fit = match self {
            RData::Txt(texts) => texts.iter().all(|text| fits(&[text])),
            RData::Caa { tag, .. } => fits(&[tag]),
            RData::Naptr(naptr) => fits(&[&naptr.flags, &naptr.services, &naptr.regexp]),
            RData::Svcb {
                priority, params, ..
            }
            | RData::Https {
                priority, params, ..
            } => return validate_svcb_params(*priority, params),
            _ => true,
        };
        if strings_fit {
            return Ok(());
        }
        Err(ProtoError::Message(format!(
            "A character string in {} RDATA exceeds 255 bytes",
            self.record_type().text()
        )))
    }

    pub fn encode(&self, w: &mut Writer) {
        match self.validate() {
            Ok(()) => self.write_to(w),
            Err(error) => w.fail(error.to_string()),
        }
    }

    pub fn encode_after_owner(&self, w: &mut Writer, rtype: RecordType, class: u16, ttl: u32) {
        let length_at = w.buf.len() + 8;
        w.push_array(fixed_fields(rtype, class, ttl, 0));
        self.encode(w);
        w.backpatch_len(length_at);
    }

    pub fn for_each_part(&self, part: impl FnMut(&[u8])) {
        self.write_to(&mut Uncompressed(part));
    }

    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.push_canonical(&mut out);
        out
    }

    pub fn push_canonical(&self, out: &mut Vec<u8>) {
        if let RData::Unknown(rtype, raw) = self {
            if let Some(lowered) = obsolete::canonical(RecordType(*rtype), raw) {
                return out.extend_from_slice(&lowered);
            }
        }
        self.write_to(&mut Canonical(out));
    }
}

fn fixed_fields(rtype: RecordType, class: u16, ttl: u32, len: u16) -> [u8; 10] {
    let mut fixed = [0; 10];
    fixed[..2].copy_from_slice(&rtype.0.to_be_bytes());
    fixed[2..4].copy_from_slice(&class.to_be_bytes());
    fixed[4..8].copy_from_slice(&ttl.to_be_bytes());
    fixed[8..].copy_from_slice(&len.to_be_bytes());
    fixed
}

/// Its names may point into the message it was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireRecord<'a> {
    pub owner: &'a [u8],
    pub rtype: RecordType,
    pub ttl: u32,
    pub rdata: &'a [u8],
}

impl WireRecord<'_> {
    pub fn wire_bytes(&self) -> usize {
        self.owner.len() + fixed_fields(self.rtype, 0, 0, 0).len() + self.rdata.len()
    }

    pub fn append_to(&self, out: &mut Vec<u8>) {
        let len = self.rdata.len() as u16;
        out.extend_from_slice(self.owner);
        out.extend(fixed_fields(self.rtype, DnsClass::IN.0, self.ttl, len));
        out.extend_from_slice(self.rdata);
    }

    pub fn encode(&self, w: &mut Writer) {
        w.push_name(self.owner);
        self.encode_after_owner(w);
    }

    pub fn encode_after_owner(&self, w: &mut Writer) {
        let length_at = w.buf.len() + 8;
        let len = self.rdata.len() as u16;
        w.push_array(fixed_fields(self.rtype, DnsClass::IN.0, self.ttl, len));
        let (before, names) = match self.rtype {
            RecordType::NS | RecordType::CNAME | RecordType::PTR => (0, 1),
            RecordType::MX => (2, 1),
            RecordType::SOA => (0, 2),
            _ => return w.push_bytes(self.rdata),
        };
        let (before, mut rest) = self.rdata.split_at(before.min(self.rdata.len()));
        w.push_bytes(before);
        for _ in 0..names {
            let Some((name, after)) = split_name(rest) else {
                return w.fail(format!("Malformed {} RDATA", self.rtype.text()));
            };
            w.push_name(name);
            rest = after;
        }
        w.push_bytes(rest);
        w.backpatch_len(length_at);
    }
}

impl Record {
    pub fn on_wire<'a>(&'a self, rdata: &'a mut Vec<u8>) -> WireRecord<'a> {
        rdata.clear();
        self.rdata
            .for_each_part(|part| rdata.extend_from_slice(part));
        WireRecord {
            owner: self.name.as_uncompressed_wire(),
            rtype: self.rtype,
            ttl: self.ttl,
            rdata,
        }
    }

    /// RFC 2181 leaves the TTL out when comparing records.
    pub fn canonical_key(&self) -> Vec<u8> {
        let mut out = self.name.canonical_key();
        out.extend_from_slice(&self.rtype.0.to_be_bytes());
        out.extend_from_slice(&self.class.0.to_be_bytes());
        self.rdata.push_canonical(&mut out);
        out
    }
}

#[cfg(test)]
#[path = "../../tests/unit/rdata/encode.rs"]
mod tests;
