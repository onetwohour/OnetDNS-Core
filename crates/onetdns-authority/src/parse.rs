use onetdns_core::from_hex;
use onetdns_proto::master_file::for_each_logical_line;
use onetdns_proto::{Name, ProtoError, RData, Record, RecordType, Soa};

use crate::budget::Records;
use crate::{svcb, Zone};

pub fn parse_zone(text: &str, default_origin: &str) -> Result<Zone, String> {
    Zone::build(parse_records(text, default_origin)?)
}

pub fn parse_records(text: &str, default_origin: &str) -> Result<Records, String> {
    let origin = Name::from_str(default_origin).map_err(|_| "Invalid origin".to_string())?;
    read_records(text, origin, |_| None)
}

pub fn parse_added_records(text: &str, zone: &Zone) -> Result<Records, String> {
    read_records(text, zone.origin().clone(), |record| {
        zone.rrset_ttl(&record.name, record.rtype)
    })
}

fn read_records(
    text: &str,
    mut origin: Name,
    joined_ttl: impl Fn(&Record) -> Option<u32>,
) -> Result<Records, String> {
    let mut default_ttl: u32 = 3600;
    let mut last_owner: Option<Name> = None;
    let mut records = Records::default();

    for_each_logical_line(text, |started_ws, content| {
        let toks = tokenize(content);
        if toks.is_empty() {
            return Ok(());
        }

        if toks[0].eq_ignore_ascii_case("$ORIGIN") {
            origin = parse_name(
                toks.get(1).ok_or("$ORIGIN directive has no value")?,
                &origin,
            )?;
            return Ok(());
        }
        if toks[0].eq_ignore_ascii_case("$TTL") {
            default_ttl = parse_ttl(toks.get(1).ok_or("$TTL directive has no value")?)?;
            return Ok(());
        }

        let mut i = 0usize;
        let owner = if started_ws {
            last_owner.clone().unwrap_or_else(|| origin.clone())
        } else {
            let o = parse_name(&toks[0], &origin)?;
            i = 1;
            o
        };
        last_owner = Some(owner.clone());

        let mut ttl = None;
        loop {
            let t = toks
                .get(i)
                .ok_or("The record is incomplete because its type is missing")?;
            if t.eq_ignore_ascii_case("IN") {
                i += 1;
                continue;
            }
            if let Ok(n) = parse_ttl(t) {
                ttl = Some(n);
                i += 1;
                continue;
            }
            break;
        }

        let rtype = toks[i].clone();
        i += 1;
        let rdata = parse_rdata(&rtype, &toks[i..], &origin)?;
        let mut record = Record::new(owner.clone(), ttl.unwrap_or(default_ttl), rdata);
        if let (None, Some(joined)) = (ttl, joined_ttl(&record)) {
            record.ttl = joined;
        }
        records.push(record)
    })?;
    Ok(records)
}

pub fn parse_rdata_text(rtype: &str, text: &str, origin: &Name) -> Result<RData, String> {
    parse_rdata(rtype, &tokenize(text), origin)
}

/// RFC 8976 allows nothing shorter.
const ZONEMD_MIN_DIGEST: usize = 12;

/// RFC 3597.
const GENERIC: &str = r"\#";

fn parse_rdata(rtype: &str, toks: &[String], origin: &Name) -> Result<RData, String> {
    let f = Fields {
        rtype,
        toks,
        origin,
    };
    let rd = match rtype.to_ascii_uppercase().as_str() {
        _ if toks.first().is_some_and(|tok| tok == GENERIC) => generic(&f)?,
        "A" => {
            let [address] = f.exact()?;
            RData::A(
                address
                    .parse()
                    .map_err(|_| "Invalid IPv4 address in A record")?,
            )
        }
        "AAAA" => {
            let [address] = f.exact()?;
            RData::Aaaa(
                address
                    .parse()
                    .map_err(|_| "Invalid IPv6 address in AAAA record")?,
            )
        }
        "NS" => RData::Ns(f.only_name()?),
        "CNAME" => RData::Cname(f.only_name()?),
        "DNAME" => RData::Dname(f.only_name()?),
        "PTR" => RData::Ptr(f.only_name()?),
        "MX" => mx(&f)?,
        "TXT" => RData::Txt(toks.iter().map(|t| unescape_char_string(t)).collect()),
        "CAA" => caa(&f)?,
        "SRV" => srv(&f)?,
        "SOA" => soa(&f)?,
        "TLSA" => tlsa(&f)?,
        "SSHFP" => sshfp(&f)?,
        "NAPTR" => naptr(&f)?,
        "URI" => uri(&f)?,
        "SVCB" => {
            let (priority, target, params) = service(&f)?;
            RData::Svcb {
                priority,
                target,
                params,
            }
        }
        "HTTPS" => {
            let (priority, target, params) = service(&f)?;
            RData::Https {
                priority,
                target,
                params,
            }
        }
        "DNSKEY" => RData::Unknown(48, dnskey(&f)?),
        "CDNSKEY" => RData::Unknown(60, dnskey(&f)?),
        "RRSIG" => RData::Unknown(46, rrsig(&f)?),
        "NSEC" => RData::Unknown(47, nsec(&f)?),
        "NSEC3" => RData::Unknown(50, nsec3(&f)?),
        "NSEC3PARAM" => RData::Unknown(51, nsec3param(&f)?),
        "DS" => RData::Unknown(43, ds(&f)?),
        "CDS" => RData::Unknown(59, ds(&f)?),
        "ZONEMD" => RData::Unknown(63, zonemd(&f)?),
        other => {
            return Err(match RecordType::from_name(other) {
                Some(_) => format!("{rtype} records must use the RFC 3597 \\# format"),
                None => format!("Unsupported record type: {other}"),
            })
        }
    };
    rd.validate()
        .map_err(|error| format!("Invalid {rtype} RDATA: {error}"))?;
    Ok(rd)
}

struct Fields<'a> {
    rtype: &'a str,
    toks: &'a [String],
    origin: &'a Name,
}

impl<'a> Fields<'a> {
    fn split<const N: usize>(&self) -> Result<(&'a [String; N], &'a [String]), String> {
        self.toks
            .split_first_chunk()
            .ok_or_else(|| self.incomplete())
    }

    /// A dropped token would serve half of what was written and report nothing.
    fn exact<const N: usize>(&self) -> Result<&'a [String; N], String> {
        match self.split()? {
            (fields, []) => Ok(fields),
            (_, [extra, ..]) => Err(format!("{} RDATA has extra text: {extra}", self.rtype)),
        }
    }

    fn spanning<const N: usize>(&self) -> Result<(&'a [String; N], &'a [String]), String> {
        match self.split()? {
            (_, []) => Err(self.incomplete()),
            fields => Ok(fields),
        }
    }

    fn incomplete(&self) -> String {
        format!("{} RDATA is incomplete", self.rtype)
    }

    fn name(&self, tok: &str) -> Result<Name, String> {
        parse_name(tok, self.origin)
    }

    fn only_name(&self) -> Result<Name, String> {
        let [name] = self.exact()?;
        self.name(name)
    }
}

fn mx(f: &Fields) -> Result<RData, String> {
    let [preference, exchange] = f.exact()?;
    Ok(RData::Mx {
        preference: preference.parse().map_err(|_| "Invalid MX preference")?,
        exchange: f.name(exchange)?,
    })
}

fn caa(f: &Fields) -> Result<RData, String> {
    let ([flags, tag], value) = f.spanning()?;
    Ok(RData::Caa {
        flags: flags.parse().map_err(|_| "Invalid CAA flags")?,
        tag: unescape_char_string(tag).into_boxed_slice(),
        value: unescape_char_string(&value.join(" ")).into_boxed_slice(),
    })
}

fn srv(f: &Fields) -> Result<RData, String> {
    let [priority, weight, port, target] = f.exact()?;
    Ok(RData::Srv {
        priority: priority.parse().map_err(|_| "Invalid SRV priority")?,
        weight: weight.parse().map_err(|_| "Invalid SRV weight")?,
        port: port.parse().map_err(|_| "Invalid SRV port")?,
        target: f.name(target)?,
    })
}

fn soa(f: &Fields) -> Result<RData, String> {
    let [mname, rname, serial, refresh, retry, expire, minimum] = f.exact()?;
    Ok(RData::soa(Soa {
        mname: f.name(mname)?,
        rname: f.name(rname)?,
        serial: serial.parse().map_err(|_| "Invalid SOA serial")?,
        refresh: parse_ttl(refresh)?,
        retry: parse_ttl(retry)?,
        expire: parse_ttl(expire)?,
        minimum: parse_ttl(minimum)?,
    }))
}

fn tlsa(f: &Fields) -> Result<RData, String> {
    let ([usage, selector, matching], data) = f.spanning()?;
    Ok(RData::Tlsa {
        usage: usage.parse().map_err(|_| "Invalid TLSA usage")?,
        selector: selector.parse().map_err(|_| "Invalid TLSA selector")?,
        matching: matching.parse().map_err(|_| "Invalid TLSA matching type")?,
        data: from_hex(&data.join("")).ok_or("Invalid TLSA hex data")?,
    })
}

fn sshfp(f: &Fields) -> Result<RData, String> {
    let ([algorithm, fp_type], fingerprint) = f.spanning()?;
    Ok(RData::Sshfp {
        algorithm: algorithm.parse().map_err(|_| "Invalid SSHFP algorithm")?,
        fp_type: fp_type
            .parse()
            .map_err(|_| "Invalid SSHFP fingerprint type")?,
        fingerprint: from_hex(&fingerprint.join("")).ok_or("Invalid SSHFP hex fingerprint")?,
    })
}

fn naptr(f: &Fields) -> Result<RData, String> {
    let [order, preference, flags, services, regexp, replacement] = f.exact()?;
    Ok(RData::Naptr(Box::new(onetdns_proto::Naptr {
        order: order.parse().map_err(|_| "Invalid NAPTR order")?,
        preference: preference.parse().map_err(|_| "Invalid NAPTR preference")?,
        flags: unescape_char_string(flags),
        services: unescape_char_string(services),
        regexp: unescape_char_string(regexp),
        replacement: f.name(replacement)?,
    })))
}

fn uri(f: &Fields) -> Result<RData, String> {
    let ([priority, weight], target) = f.spanning()?;
    Ok(RData::Uri {
        priority: priority.parse().map_err(|_| "Invalid URI priority")?,
        weight: weight.parse().map_err(|_| "Invalid URI weight")?,
        target: unescape_char_string(&target.join(" ")),
    })
}

fn service(f: &Fields) -> Result<(u16, Name, Box<[(u16, Box<[u8]>)]>), String> {
    let ([priority, target], written) = f.split()?;
    let priority: u16 = priority.parse().map_err(|_| "Invalid SVCB priority")?;
    let target = f.name(target)?;
    let mut params = Vec::with_capacity(written.len());
    for param in written {
        let (name, value) = match param.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (param.as_str(), None),
        };
        let (key, wire) = svcb::parse_param(name, value)?;
        params.push((key, wire.into_boxed_slice()));
    }
    params.sort_unstable_by_key(|(key, _)| *key);
    Ok((priority, target, params.into_boxed_slice()))
}

fn dnskey(f: &Fields) -> Result<Vec<u8>, String> {
    let rtype = f.rtype;
    let ([flags, protocol, algorithm], key) = f.spanning()?;
    let flags: u16 = flags
        .parse()
        .map_err(|_| format!("Invalid {rtype} flags"))?;
    let protocol: u8 = protocol
        .parse()
        .map_err(|_| format!("Invalid {rtype} protocol"))?;
    let algorithm: u8 = algorithm
        .parse()
        .map_err(|_| format!("Invalid {rtype} algorithm"))?;
    let key = base64_decode(&key.join(""))
        .ok_or_else(|| format!("{rtype} public key is not valid base64"))?;
    let mut wire = Vec::with_capacity(4 + key.len());
    wire.extend_from_slice(&flags.to_be_bytes());
    wire.push(protocol);
    wire.push(algorithm);
    wire.extend_from_slice(&key);
    Ok(wire)
}

fn rrsig(f: &Fields) -> Result<Vec<u8>, String> {
    let (
        [covered, algorithm, labels, original_ttl, expiration, inception, key_tag, signer],
        signature,
    ) = f.spanning()?;
    let covered = RecordType::from_name(covered)
        .ok_or_else(|| format!("Unknown type covered by RRSIG: {covered}"))?
        .0;
    let algorithm: u8 = algorithm.parse().map_err(|_| "Invalid RRSIG algorithm")?;
    let labels: u8 = labels.parse().map_err(|_| "Invalid RRSIG label count")?;
    let original_ttl = parse_ttl(original_ttl)?;
    let expiration = parse_dnssec_time(expiration)?;
    let inception = parse_dnssec_time(inception)?;
    let key_tag: u16 = key_tag.parse().map_err(|_| "Invalid RRSIG key tag")?;
    let signer = f.name(signer)?;
    let signature =
        base64_decode(&signature.join("")).ok_or("RRSIG signature is not valid base64")?;
    let signer = signer.as_uncompressed_wire();
    let mut wire = Vec::with_capacity(18 + signer.len() + signature.len());
    wire.extend_from_slice(&covered.to_be_bytes());
    wire.push(algorithm);
    wire.push(labels);
    wire.extend_from_slice(&original_ttl.to_be_bytes());
    wire.extend_from_slice(&expiration.to_be_bytes());
    wire.extend_from_slice(&inception.to_be_bytes());
    wire.extend_from_slice(&key_tag.to_be_bytes());
    wire.extend_from_slice(signer);
    wire.extend_from_slice(&signature);
    Ok(wire)
}

fn nsec(f: &Fields) -> Result<Vec<u8>, String> {
    let ([next], types) = f.split()?;
    let mut wire = f.name(next)?.as_uncompressed_wire().to_vec();
    wire.extend_from_slice(&type_bitmap(types)?);
    Ok(wire)
}

fn nsec3(f: &Fields) -> Result<Vec<u8>, String> {
    let ([hash, flags, iterations, salt, next], types) = f.split()?;
    let mut wire = nsec3_head(hash, flags, iterations, salt, "NSEC3")?;
    let next = onetdns_core::from_base32hex(next.as_bytes())
        .ok_or("NSEC3 next hash is not valid base32hex")?;
    let len = u8::try_from(next.len()).map_err(|_| "NSEC3 next hash is too long".to_string())?;
    wire.push(len);
    wire.extend_from_slice(&next);
    wire.extend_from_slice(&type_bitmap(types)?);
    Ok(wire)
}

fn nsec3param(f: &Fields) -> Result<Vec<u8>, String> {
    let [hash, flags, iterations, salt] = f.exact()?;
    nsec3_head(hash, flags, iterations, salt, "NSEC3PARAM")
}

fn ds(f: &Fields) -> Result<Vec<u8>, String> {
    let ([key_tag, algorithm, digest_type], digest) = f.spanning()?;
    let key_tag: u16 = key_tag.parse().map_err(|_| "Invalid DS key tag")?;
    let algorithm: u8 = algorithm.parse().map_err(|_| "Invalid DS algorithm")?;
    let digest_type: u8 = digest_type.parse().map_err(|_| "Invalid DS digest type")?;
    let digest = from_hex(&digest.join("")).ok_or("Invalid DS hex digest")?;
    let mut wire = Vec::with_capacity(4 + digest.len());
    wire.extend_from_slice(&key_tag.to_be_bytes());
    wire.push(algorithm);
    wire.push(digest_type);
    wire.extend_from_slice(&digest);
    Ok(wire)
}

fn zonemd(f: &Fields) -> Result<Vec<u8>, String> {
    let ([serial, scheme, hash_alg], digest) = f.spanning()?;
    let serial: u32 = serial.parse().map_err(|_| "Invalid ZONEMD serial")?;
    let scheme: u8 = scheme.parse().map_err(|_| "Invalid ZONEMD scheme")?;
    let hash_alg: u8 = hash_alg
        .parse()
        .map_err(|_| "Invalid ZONEMD hash algorithm")?;
    let digest = from_hex(&digest.join("")).ok_or("Invalid ZONEMD hex digest")?;
    if digest.len() < ZONEMD_MIN_DIGEST {
        return Err(format!(
            "ZONEMD digest must be at least {ZONEMD_MIN_DIGEST} bytes"
        ));
    }
    let mut wire = Vec::with_capacity(6 + digest.len());
    wire.extend_from_slice(&serial.to_be_bytes());
    wire.push(scheme);
    wire.push(hash_alg);
    wire.extend_from_slice(&digest);
    Ok(wire)
}

/// RFC 3597: a type this server knows is read as that type in this form too.
fn generic(f: &Fields) -> Result<RData, String> {
    let Some(rtype) = RecordType::from_name(f.rtype) else {
        return Err(format!(
            "Unsupported record type: {}",
            f.rtype.to_ascii_uppercase()
        ));
    };
    let ([_, len], hex) = f.split()?;
    let len: usize = len.parse().map_err(|_| "Invalid \\# length".to_string())?;
    let bytes = from_hex(&hex.concat()).ok_or("Invalid RFC 3597 hex data")?;
    if bytes.len() != len {
        return Err(format!(
            "\\# length mismatch: declared {len}, actual {}",
            bytes.len()
        ));
    }
    RData::from_uncompressed_wire(rtype, &bytes).map_err(|error| match error {
        ProtoError::Eof => f.incomplete(),
        error => format!("Invalid {} RDATA: {error}", f.rtype),
    })
}

pub fn parse_name(tok: &str, origin: &Name) -> Result<Name, String> {
    if tok == "@" {
        return Ok(origin.clone());
    }
    if ends_at_root(tok) {
        return Name::from_str(tok).map_err(|_| format!("Invalid name: {tok}"));
    }
    // As labels: joined text could move a label boundary.
    let relative = Name::from_str(tok).map_err(|_| format!("Invalid name: {tok}"))?;
    let mut labels: Vec<Vec<u8>> = relative.labels().map(<[u8]>::to_vec).collect();
    labels.extend(origin.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).map_err(|_| format!("Invalid name: {tok}"))
}

fn ends_at_root(tok: &str) -> bool {
    tok.strip_suffix('.')
        .is_some_and(|rest| (rest.len() - rest.trim_end_matches('\\').len()) % 2 == 0)
}

fn parse_ttl(s: &str) -> Result<u32, String> {
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n);
    }

    let mut total: u64 = 0;
    let mut num: u64 = 0;
    let mut saw = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add(c as u64 - '0' as u64);
            saw = true;
        } else {
            let mult = match c.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return Err(format!("Invalid TTL: {s}")),
            };
            total = total.saturating_add(num.saturating_mul(mult));
            num = 0;
        }
    }
    if !saw {
        return Err(format!("Invalid TTL: {s}"));
    }
    total = total.saturating_add(num);
    Ok(total.min(u32::MAX as u64) as u32)
}

fn tokenize(s: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut quoted = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push('\\');
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => {
                in_q = !in_q;
                quoted = true;
            }
            _ if in_q => cur.push(c),
            _ if c.is_whitespace() => {
                if !cur.is_empty() || quoted {
                    toks.push(token(std::mem::take(&mut cur), quoted));
                    quoted = false;
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() || quoted {
        toks.push(token(cur, quoted));
    }
    toks
}

/// Quoted, `\#` is only the character `#`.
fn token(text: String, quoted: bool) -> String {
    if quoted && text == GENERIC {
        return "#".to_string();
    }
    text
}

/// RFC 4034.
fn type_bitmap(toks: &[String]) -> Result<Vec<u8>, String> {
    let mut windows: std::collections::BTreeMap<u8, [u8; 32]> = std::collections::BTreeMap::new();
    for tok in toks {
        let number = RecordType::from_name(tok)
            .ok_or_else(|| format!("Unknown type: {tok}"))?
            .0;
        let window = (number >> 8) as u8;
        let bit = (number & 0xff) as usize;
        let bytes = windows.entry(window).or_insert([0u8; 32]);
        bytes[bit / 8] |= 0x80 >> (bit % 8);
    }
    let mut out = Vec::new();
    for (window, bytes) in windows {
        let len = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        if len == 0 {
            continue;
        }
        out.push(window);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    Ok(out)
}

fn nsec3_head(
    hash: &str,
    flags: &str,
    iterations: &str,
    salt: &str,
    rtype: &str,
) -> Result<Vec<u8>, String> {
    let hash: u8 = hash
        .parse()
        .map_err(|_| format!("Invalid {rtype} hash algorithm"))?;
    let flags: u8 = flags
        .parse()
        .map_err(|_| format!("Invalid {rtype} flags"))?;
    let iterations: u16 = iterations
        .parse()
        .map_err(|_| format!("Invalid {rtype} iteration count"))?;
    let salt = if salt == "-" {
        Vec::new()
    } else {
        from_hex(salt).ok_or_else(|| format!("{rtype} salt is not hex"))?
    };
    let salt_len = u8::try_from(salt.len()).map_err(|_| format!("{rtype} salt is too long"))?;
    let mut wire = Vec::with_capacity(5 + salt.len());
    wire.push(hash);
    wire.push(flags);
    wire.extend_from_slice(&iterations.to_be_bytes());
    wire.push(salt_len);
    wire.extend_from_slice(&salt);
    Ok(wire)
}

/// YYYYMMDDHHmmSS or plain seconds.
fn parse_dnssec_time(tok: &str) -> Result<u32, String> {
    if tok.len() != 14 || !tok.bytes().all(|b| b.is_ascii_digit()) {
        return tok
            .parse::<u32>()
            .map_err(|_| format!("Invalid RRSIG time: {tok}"));
    }
    let field = |range: std::ops::Range<usize>| -> u64 { tok[range].parse().unwrap_or(0) };
    let (year, month, day) = (field(0..4), field(4..6), field(6..8));
    let (hour, minute, second) = (field(8..10), field(10..12), field(12..14));
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(format!("Invalid RRSIG time: {tok}"));
    }
    // A year that starts in March has its leap day last.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year / 400;
    let year_of_era = shifted_year - era * 400;
    let month_shift = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_shift + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era) as i64 - 719_468;
    let seconds = days * 86_400 + (hour * 3600 + minute * 60 + second) as i64;
    u32::try_from(seconds).map_err(|_| format!("RRSIG time is out of range: {tok}"))
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        acc = (acc << 6) | u32::from(val(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// `\DDD` is a byte; past 255 or with fewer digits the next character is literal.
pub(crate) fn unescape_char_string(tok: &str) -> Vec<u8> {
    let b = tok.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            if b[i + 1].is_ascii_digit()
                && i + 3 < b.len()
                && b[i + 2].is_ascii_digit()
                && b[i + 3].is_ascii_digit()
            {
                let d = (b[i + 1] - b'0') as u16 * 100
                    + (b[i + 2] - b'0') as u16 * 10
                    + (b[i + 3] - b'0') as u16;
                if d <= 255 {
                    out.push(d as u8);
                    i += 4;
                    continue;
                }
            }
            out.push(b[i + 1]);
            i += 2;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
#[path = "../tests/unit/parse.rs"]
mod tests;
