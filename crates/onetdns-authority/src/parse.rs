//! RFC 1035 zone file parser. File, directory, and database sources all hand their text here
//! instead of interpreting formats themselves, so input validation lives in one place.
//!
//! Input is untrusted: zone text can be uploaded through the control plane, and database rows may
//! not come from this server. It must not panic on any input, and it is one of the panic sweep's
//! entry points.

use onetdns_core::from_hex;
use onetdns_proto::master_file::for_each_logical_line;
use onetdns_proto::{Name, ProtoError, RData, Record, RecordType, Soa};

use crate::budget::{ZoneFootprint, ZONE_RECORDS};
use crate::Zone;

/// Fails when there is no SOA or more than one, or as `parse_records` does. Exactly one SOA: with
/// two, the zone's serial is undefined and transfers and updates disagree.
pub fn parse_zone(text: &str, default_origin: &str) -> Result<Zone, String> {
    let records = parse_records(text, default_origin)?;
    let (soa_owner, soa_ttl, soa_rec) = {
        let mut soas = records.iter().filter_map(|record| match &record.rdata {
            RData::Soa(soa) => Some((record.name.clone(), record.ttl, soa.as_ref().clone())),
            _ => None,
        });
        let soa: (Name, u32, Soa) = soas.next().ok_or("The zone has no SOA".to_string())?;
        if soas.next().is_some() {
            return Err("A zone must have exactly one apex SOA".to_string());
        }
        soa
    };
    Zone::from_flat_records(soa_owner, soa_rec, soa_ttl, records)
}

/// Reads line by line with carried state: directives change the origin and default TTL, and a line
/// starting with whitespace inherits the previous owner. Class and TTL may come in either order, so
/// they are taken off the front until the type appears. A leading BOM is dropped; `default_origin`
/// applies when the file has no directive.
///
/// Fails when the record count exceeds the zone limit or when a line is malformed.
pub fn parse_records(text: &str, default_origin: &str) -> Result<Vec<Record>, String> {
    let mut origin = Name::from_str(default_origin).map_err(|_| "Invalid origin".to_string())?;
    let mut default_ttl: u32 = 3600;
    let mut last_owner: Option<Name> = Some(origin.clone());
    let estimated_records = text
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            !line.is_empty() && !line.starts_with(';') && !line.starts_with('$')
        })
        .count()
        .min(ZONE_RECORDS);
    let mut records = Vec::with_capacity(estimated_records);
    let mut footprint = ZoneFootprint::default();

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
            last_owner
                .clone()
                .ok_or("Missing owner (the first line starts with whitespace)")?
        } else {
            let o = parse_name(&toks[0], &origin)?;
            i = 1;
            o
        };
        last_owner = Some(owner.clone());

        let mut ttl = default_ttl;
        loop {
            let t = toks
                .get(i)
                .ok_or("The record is incomplete because its type is missing")?;
            if t.eq_ignore_ascii_case("IN") {
                i += 1;
                continue;
            }
            if let Ok(n) = parse_ttl(t) {
                ttl = n;
                i += 1;
                continue;
            }
            break;
        }

        let rtype = toks[i].clone();
        i += 1;
        let rdata = parse_rdata(&rtype, &toks[i..], &origin)?;
        if records.len() >= ZONE_RECORDS {
            return Err(format!(
                "The zone has more records than allowed ({ZONE_RECORDS})"
            ));
        }
        let record = Record::new(owner.clone(), ttl, rdata);
        footprint.add(&record)?;
        records.push(record);
        Ok(())
    })?;
    Ok(records)
}

/// RFC 8976 allows nothing shorter; a shorter value proves nothing about zone integrity.
const ZONEMD_MIN_DIGEST: usize = 12;

/// The token that starts RDATA written in the RFC 3597 generic form.
const GENERIC: &str = r"\#";

/// Known types are parsed into structure, whichever form they are written in; unknown types are
/// taken in generic form as uninterpreted bytes. Everything goes through validate at the end: a
/// value that parses but violates the spec would otherwise surface only when encoding a response.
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

/// One record's RDATA tokens, and what reading them needs.
struct Fields<'a> {
    /// The type as written, for messages.
    rtype: &'a str,
    toks: &'a [String],
    origin: &'a Name,
}

impl<'a> Fields<'a> {
    /// The first `N` fields and the tokens after them.
    fn split<const N: usize>(&self) -> Result<(&'a [String; N], &'a [String]), String> {
        self.toks
            .split_first_chunk()
            .ok_or_else(|| self.incomplete())
    }

    /// Exactly `N` fields. A token left over is refused: dropped, `x A 192.0.2.1 192.0.2.2` would
    /// serve one address and report nothing.
    fn exact<const N: usize>(&self) -> Result<&'a [String; N], String> {
        match self.split()? {
            (fields, []) => Ok(fields),
            (_, [extra, ..]) => Err(format!("{} RDATA has extra text: {extra}", self.rtype)),
        }
    }

    /// The first `N` fields and the tokens of a last field written across all that follow.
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

/// SVCB and HTTPS: priority, target, and parameters in any order, kept in the key order the wire
/// form requires.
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
        let (key, wire) = svcb_param(name, value)?;
        params.push((key, wire.into_boxed_slice()));
    }
    params.sort_unstable_by_key(|(key, _)| *key);
    Ok((priority, target, params.into_boxed_slice()))
}

/// DNSKEY, and CDNSKEY, which has the same form.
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

/// DS, and CDS, which has the same form.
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

/// RFC 3597 form, `\# <length> <hex>`. Any type may be written this way; one this server knows is
/// read as that type, as RFC 3597 requires.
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

/// @ is the origin, a trailing dot means absolute, and anything else gets the origin appended.
/// Breaking this rule would make one zone file produce different names depending on the origin.
fn parse_name(tok: &str, origin: &Name) -> Result<Name, String> {
    if tok == "@" {
        return Ok(origin.clone());
    }
    if tok.ends_with('.') && !tok.ends_with(r"\.") {
        return Name::from_str(tok).map_err(|_| format!("Invalid name: {tok}"));
    }
    // The origin is appended as labels; joining presentation strings would mix in bytes that need
    // escaping and move label boundaries when read back.
    let relative = Name::from_str(tok).map_err(|_| format!("Invalid name: {tok}"))?;
    let mut labels: Vec<Vec<u8>> = relative.labels().map(<[u8]>::to_vec).collect();
    labels.extend(origin.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).map_err(|_| format!("Invalid name: {tok}"))
}

/// Accepts plain numbers and suffixed forms such as 1h30m. Sums saturate and are clamped to 32 bits
/// at the end, so large values stop at the limit instead of overflowing. Errors on no digits or an
/// unknown suffix.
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

/// Spaces inside quotes do not split, and backslash escapes are left for each type's parser. An
/// empty quoted pair is one token: TXT's empty string.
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

/// Only an unquoted `\#` starts the generic form; quoted, it is the character `#`.
fn token(text: String, quoted: bool) -> String {
    if quoted && text == GENERIC {
        return "#".to_string();
    }
    text
}

/// RFC 4034 type bitmap for NSEC and NSEC3: windows by the type's high byte, each written only up
/// to its last used byte. Untrimmed windows make validators read the bitmap differently and break
/// denial proofs.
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

/// Shared prefix of NSEC3 and NSEC3PARAM: hash algorithm, flags, iterations, salt. No salt is
/// written as -.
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

/// The spec allows both YYYYMMDDHHmmSS and plain seconds. Returns seconds since 1970.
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
    // Days since 1970-01-01. Starting the year in March puts the leap day last, so the leap year
    // correction is one line.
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

/// For DNSKEY, RRSIG, and ech values. These often span several tokens, so whitespace is skipped.
/// None on characters outside the alphabet.
fn base64_decode(s: &str) -> Option<Vec<u8>> {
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

/// The RFC 9460 registry. keyNNNNN is the caller's job.
fn svcb_key_number(name: &str) -> Option<u16> {
    Some(match name {
        "mandatory" => 0,
        "alpn" => 1,
        "no-default-alpn" => 2,
        "port" => 3,
        "ipv4hint" => 4,
        "ech" => 5,
        "ipv6hint" => 6,
        _ => return None,
    })
}

/// mandatory lists key names too, so it uses the same rule.
fn svcb_key_of(name: &str) -> Result<u16, String> {
    if let Some(key) = svcb_key_number(name) {
        return Ok(key);
    }
    name.strip_prefix("key")
        .and_then(|digits| digits.parse::<u16>().ok())
        .ok_or_else(|| format!("Invalid SVCB parameter key: {name}"))
}

/// Comma-separated list per RFC 9460: a comma inside an item is escaped with a backslash, as is the
/// backslash itself. Unescaping first would make escaped commas look like separators.
fn split_escaped_list(value: &[u8]) -> Vec<Vec<u8>> {
    let mut items = vec![Vec::new()];
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b'\\' if i + 1 < value.len() => {
                items
                    .last_mut()
                    .expect("There is always at least one item")
                    .push(value[i + 1]);
                i += 2;
            }
            b',' => {
                items.push(Vec::new());
                i += 1;
            }
            byte => {
                items
                    .last_mut()
                    .expect("There is always at least one item")
                    .push(byte);
                i += 1;
            }
        }
    }
    items
}

/// RFC 9460 defines the presentation format per key. Missing a registered key would make a zone
/// unloadable, so all seven in use are handled. Unregistered keyNNNNN values are character-strings
/// decoded straight to wire. `value` is the token after =, if any.
fn svcb_param(name: &str, value: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let key = svcb_key_of(name)?;
    let raw = value.map(unescape_char_string).unwrap_or_default();
    let missing = |what: &str| format!("SVCB {what} has no value");

    let wire = match key {
        0 => {
            if raw.is_empty() {
                return Err(missing("mandatory"));
            }
            let mut keys = Vec::new();
            for item in split_escaped_list(&raw) {
                let item = String::from_utf8(item)
                    .map_err(|_| "Invalid SVCB mandatory value".to_string())?;
                keys.push(svcb_key_of(&item)?);
            }
            keys.sort_unstable();
            keys.dedup();
            keys.iter().flat_map(|k| k.to_be_bytes()).collect()
        }
        1 => {
            if raw.is_empty() {
                return Err(missing("alpn"));
            }
            let mut out = Vec::new();
            for id in split_escaped_list(&raw) {
                if id.is_empty() || id.len() > 255 {
                    return Err("Invalid SVCB alpn entry length".to_string());
                }
                out.push(id.len() as u8);
                out.extend_from_slice(&id);
            }
            out
        }
        2 => {
            if !raw.is_empty() {
                return Err("SVCB no-default-alpn takes no value".to_string());
            }
            Vec::new()
        }
        3 => {
            let text = String::from_utf8(raw).map_err(|_| missing("port"))?;
            let port: u16 = text.parse().map_err(|_| "Invalid SVCB port".to_string())?;
            port.to_be_bytes().to_vec()
        }
        4 | 6 => {
            if raw.is_empty() {
                return Err(missing(if key == 4 { "ipv4hint" } else { "ipv6hint" }));
            }
            let mut out = Vec::new();
            for item in split_escaped_list(&raw) {
                let text =
                    String::from_utf8(item).map_err(|_| "Invalid SVCB address hint".to_string())?;
                if key == 4 {
                    let ip: std::net::Ipv4Addr = text
                        .parse()
                        .map_err(|_| format!("Invalid SVCB ipv4hint address: {text}"))?;
                    out.extend_from_slice(&ip.octets());
                } else {
                    let ip: std::net::Ipv6Addr = text
                        .parse()
                        .map_err(|_| format!("Invalid SVCB ipv6hint address: {text}"))?;
                    out.extend_from_slice(&ip.octets());
                }
            }
            out
        }
        5 => {
            let text = String::from_utf8(raw).map_err(|_| missing("ech"))?;
            base64_decode(&text).ok_or("SVCB ech value is not valid base64")?
        }
        _ => raw,
    };
    Ok((key, wire))
}

/// A backslash followed by three decimal digits becomes that byte; above 255 or with too few digits
/// it is not an escape, and the next character is taken literally. Works on bytes, so multibyte
/// characters do not shift indexes.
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
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// An editor's BOM must not swallow the first record.
    #[test]
    fn utf8_bom_prefixed_zone_parses() {
        let body = "$ORIGIN bom.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.2\n";
        let with_bom = format!("\u{feff}{body}");
        let plain = parse_zone(body, "bom.test").unwrap();
        let bommed = parse_zone(&with_bom, "bom.test").unwrap();
        assert_eq!(bommed.soa().serial, plain.soa().serial);
        assert_eq!(
            bommed.axfr_records().len(),
            plain.axfr_records().len(),
            "BOM이 첫 레코드를 삼키면 안 된다"
        );
    }

    #[test]
    fn parse_ttl_suffixes() {
        assert_eq!(parse_ttl("3600").unwrap(), 3600);
        assert_eq!(parse_ttl("1h").unwrap(), 3600);
        assert_eq!(parse_ttl("1d").unwrap(), 86_400);
        assert_eq!(parse_ttl("1h30m").unwrap(), 5400);
        assert!(parse_ttl("xx").is_err());
    }

    #[test]
    fn tokenize_quoted_txt() {
        let t = tokenize(r#"@ IN TXT "hello world" "more""#);
        assert_eq!(t, vec!["@", "IN", "TXT", "hello world", "more"]);
    }

    #[test]
    /// Grouping parentheses go, but quoted and escaped ones are part of the string.
    fn txt_keeps_quoted_and_escaped_parentheses() {
        let records = parse_records("note TXT ( \"a (b)\" c\\(d )\n", "example.test.").unwrap();
        assert_eq!(
            records[0].rdata,
            RData::Txt(vec![b"a (b)".to_vec(), b"c(d".to_vec()])
        );
    }

    #[test]
    fn unescape_roundtrips_decimal_and_char_escapes() {
        assert_eq!(unescape_char_string(r"a\010b"), vec![b'a', 10, b'b']);
        assert_eq!(unescape_char_string(r#"\"\\"#), vec![b'"', b'\\']);
        assert_eq!(unescape_char_string(r"\255"), vec![0xff]);
        assert_eq!(unescape_char_string("plain"), b"plain".to_vec());
    }

    /// Unable to read ZONEMD, a zone published with it could not be loaded at all, and digest
    /// checks would be unusable.
    #[test]
    fn zonemd_presentation_parses_to_wire() {
        let origin = Name::from_str("example").unwrap();
        let digest = "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c";
        let line = format!("ZONEMD 2018031900 1 1 {} {}", &digest[..48], &digest[48..]);
        let RData::Unknown(63, wire) =
            parse_rdata("ZONEMD", &tokenize(&line)[1..], &origin).unwrap()
        else {
            panic!("ZONEMD는 타입 번호와 원래 바이트로 담긴다");
        };
        assert_eq!(&wire[..4], &2018031900u32.to_be_bytes());
        assert_eq!(&wire[4..6], &[1, 1]);
        assert_eq!(wire.len(), 6 + 48);
        assert!(parse_rdata("ZONEMD", &tokenize("ZONEMD 1 1 1 00ff")[1..], &origin).is_err());

        let text = format!(
            "$ORIGIN example.\n@ 86400 IN SOA ns1 admin 2018031900 1800 900 604800 86400\n@ 86400 IN NS ns1\nns1 3600 IN A 203.0.113.63\n@ 86400 IN ZONEMD 2018031900 1 1 (\n {}\n {} )\n",
            &digest[..48],
            &digest[48..]
        );
        parse_zone(&text, "example").expect("괄호로 나눈 ZONEMD가 든 영역");
    }

    /// An empty non-terminal's NSEC3 lists no types, and a presigned zone has one for every such
    /// name.
    #[test]
    fn presigned_zone_with_an_empty_non_terminal_loads() {
        let text = "$ORIGIN example.\n\
            @ 3600 IN SOA ns admin 1 3600 600 86400 300\n\
            @ 3600 IN NS ns\n\
            ns 3600 IN A 192.0.2.1\n\
            @ 3600 IN NSEC3PARAM 1 0 0 -\n\
            CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T 300 IN NSEC3 1 0 0 - CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5U\n";
        let zone = parse_zone(text, "example").expect("타입 없는 NSEC3가 든 영역을 읽어야 합니다");
        let nsec3 = zone
            .axfr_records()
            .into_iter()
            .find(|record| record.rtype == RecordType::NSEC3)
            .expect("NSEC3가 남아야 합니다");
        let RData::Unknown(50, wire) = &nsec3.rdata else {
            panic!("NSEC3는 타입 번호와 원래 바이트로 담긴다");
        };
        assert_eq!(
            wire.len(),
            5 + 1 + 20,
            "비트맵 없이 다음 해시에서 끝나야 합니다"
        );
    }

    /// A presigned NSEC3 zone signs its NSEC3PARAM and lists it in the apex bitmap, as a DANE
    /// zone does TLSA; unread, the zone does not load.
    #[test]
    fn signatures_and_bitmaps_read_every_registered_type() {
        let origin = Name::from_str("example").unwrap();
        let pr = |line: &str| {
            parse_rdata(
                line.split(' ').next().unwrap(),
                &tokenize(line)[1..],
                &origin,
            )
        };
        for covered in ["NSEC3PARAM", "TLSA", "SSHFP", "URI", "ZONEMD", "HINFO"] {
            let line = format!(
                "RRSIG {covered} 13 1 3600 20260901000000 20260801000000 12345 example. AQIDBA=="
            );
            pr(&line).unwrap_or_else(|error| panic!("{covered}: {error}"));
        }
        let apex =
            pr("NSEC3 1 0 0 - CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T NS SOA RRSIG DNSKEY NSEC3PARAM");
        let Ok(RData::Unknown(50, wire)) = apex else {
            panic!("NSEC3 기대: {apex:?}");
        };
        // Window 0, seven bytes: NS(2) SOA(6) RRSIG(46) DNSKEY(48) NSEC3PARAM(51).
        assert_eq!(wire[wire.len() - 9..], [0, 7, 0x22, 0, 0, 0, 0, 0x02, 0x90]);
    }

    #[test]
    fn hex_rdata_multibyte_token_does_not_panic() {
        let origin = Name::from_str("example.com").unwrap();
        for line in ["TLSA 3 1 1 €a", "SSHFP 4 2 €a", "TYPE99 \\# 2 €a"] {
            let toks = tokenize(line);
            let _ = parse_rdata(line.split(' ').next().unwrap(), &toks[1..], &origin);
        }
    }

    /// Kept as bytes, an SOA would leave its zone without one and a CNAME would not be followed.
    #[test]
    fn known_types_in_the_generic_form_read_as_their_type() {
        let records = parse_records(
            concat!(
                "a A \\# 4 C0000201\n",
                "b TYPE1 \\# 4 C0000201\n",
                "c MX \\# 5 000A 016D00\n",
                "d TXT \\# 4 03616263\n",
                "e TYPE17 \\# 4 016D0000\n",
            ),
            "example.test.",
        )
        .unwrap();
        let rdata: Vec<_> = records.into_iter().map(|record| record.rdata).collect();
        assert_eq!(
            rdata,
            [
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                RData::Mx {
                    preference: 10,
                    exchange: Name::from_str("m.").unwrap(),
                },
                RData::Txt(vec![b"abc".to_vec()]),
                RData::Unknown(17, vec![1, b'm', 0, 0]),
            ],
            "RP 같은 옛 타입만 바이트로 남고, 나머지는 자기 타입으로 읽혀야 합니다"
        );
    }

    #[test]
    fn the_generic_form_refuses_what_its_type_cannot_hold() {
        let origin = Name::from_str("example.test").unwrap();
        for line in [
            "A \\# 3 C00002",
            "A \\# 5 C000020100",
            "CNAME \\# 2 C000",
            "MX \\# 4 000A C000",
            "TYPE17 \\# 3 C00000",
        ] {
            let toks = tokenize(line);
            let parsed = parse_rdata(line.split(' ').next().unwrap(), &toks[1..], &origin);
            assert!(parsed.is_err(), "{line} 을 거절해야 합니다: {parsed:?}");
        }
    }

    #[test]
    fn fixed_fields_take_nothing_after_them() {
        for line in [
            "x A 192.0.2.1 192.0.2.2",
            "x AAAA 2001:db8::1 2001:db8::2",
            "x NS a.example. b.example.",
            "x CNAME a.example. b",
            "x DNAME a.example. b",
            "x PTR a.example. b",
            "x MX 10 m.example. 20",
            "x SRV 1 2 3 t.example. 4",
            "@ SOA ns hostmaster 1 2 3 4 5 6",
            "x NAPTR 1 2 \"u\" \"E2U+sip\" \"\" t.example. x",
            "x NSEC3PARAM 1 0 0 - 1",
        ] {
            let parsed = parse_records(line, "example.test.");
            assert!(
                parsed
                    .as_ref()
                    .is_err_and(|error| error.contains("extra text")),
                "{line} 의 남는 토큰을 거절해야 합니다: {parsed:?}"
            );
            let (fixed, _) = line.rsplit_once(' ').unwrap();
            assert!(
                parse_records(fixed, "example.test.").is_ok(),
                "{fixed} 는 읽혀야 합니다"
            );
        }
    }

    /// Unquoted, `\#` starts the generic form; quoted, it is a string like any other.
    #[test]
    fn a_quoted_generic_token_is_text() {
        let records = parse_records("note TXT \"\\#\" 4\n", "example.test.").unwrap();
        assert_eq!(
            records[0].rdata,
            RData::Txt(vec![b"#".to_vec(), b"4".to_vec()])
        );
    }

    /// Pins each type's token layout in one place.
    #[test]
    #[expect(clippy::too_many_lines)]
    fn typed_rdata_zone_parse() {
        let origin = Name::from_str("example.com").unwrap();
        let pr = |line: &str| {
            parse_rdata(
                line.split(' ').next().unwrap(),
                &tokenize(line)[1..],
                &origin,
            )
        };

        assert!(matches!(
            pr("TLSA 3 1 1 abcdef").unwrap(),
            RData::Tlsa {
                usage: 3,
                selector: 1,
                matching: 1,
                ..
            }
        ));

        assert!(matches!(
            pr("SSHFP 4 2 001122").unwrap(),
            RData::Sshfp {
                algorithm: 4,
                fp_type: 2,
                ..
            }
        ));

        let n = pr(r#"NAPTR 100 10 "U" "E2U+sip" "!regexp!" _sip.example.com"#).unwrap();
        assert!(matches!(
            n,
            RData::Naptr(ref naptr) if naptr.order == 100 && naptr.preference == 10
        ));

        assert!(matches!(
            pr(r#"URI 10 1 "https://ex.com/""#).unwrap(),
            RData::Uri {
                priority: 10,
                weight: 1,
                ..
            }
        ));

        let s = pr("SVCB 1 svc.example.net port=443").unwrap();
        match s {
            RData::Svcb {
                priority, params, ..
            } => {
                assert_eq!(priority, 1);
                assert_eq!(params[0].0, 3);
                assert_eq!(params[0].1.as_ref(), [0x01, 0xbb]);
            }
            _ => panic!("SVCB 기대"),
        }
        assert!(matches!(
            pr("HTTPS 0 svc.example.net").unwrap(),
            RData::Https { priority: 0, .. }
        ));

        let reordered = pr("SVCB 1 svc.example.net port=443 alpn=h2").unwrap();
        assert!(matches!(
            reordered,
            RData::Svcb {
                params,
                ..
            } if params.iter().map(|(key, _)| *key).collect::<Vec<_>>() == vec![1, 3]
        ));
        assert!(pr("SVCB 1 svc.example.net port=443 port=444").is_err());
        assert!(pr("SVCB 1 svc.example.net key2").is_err());

        // Registered keys and their value formats from RFC 9460, each checked down to wire bytes.
        let full = pr("HTTPS 1 svc.example.net alpn=h2,h3 port=8443 ipv4hint=192.0.2.1,192.0.2.2")
            .expect("등록된 키를 읽어야 합니다");
        match full {
            RData::Https { params, .. } => {
                let by_key = |k: u16| {
                    params
                        .iter()
                        .find(|(key, _)| *key == k)
                        .map(|(_, v)| v.to_vec())
                        .unwrap_or_default()
                };
                assert_eq!(by_key(1), b"h2h3", "alpn은 길이 프리픽스가 붙는다");
                assert_eq!(by_key(3), vec![0x20, 0xfb], "port는 2바이트 정수다");
                assert_eq!(by_key(4), vec![192, 0, 2, 1, 192, 0, 2, 2]);
            }
            other => panic!("HTTPS 기대: {other:?}"),
        }

        // A comma inside an item is escaped; unescaping first would mix it with separators.
        match pr(r"SVCB 1 . alpn=one\\,two").expect("막은 쉼표") {
            RData::Svcb { params, .. } => {
                assert_eq!(params[0].1.as_ref(), b"one,two");
            }
            other => panic!("SVCB 기대: {other:?}"),
        }

        // Values of unregistered keys are character-strings, not hex.
        match pr("SVCB 1 . key65000=hello").expect("미등록 키") {
            RData::Svcb { params, .. } => assert_eq!(params[0].1.as_ref(), b"hello"),
            other => panic!("SVCB 기대: {other:?}"),
        }

        assert!(pr("SVCB 1 . port=notanumber").is_err());
        assert!(pr("SVCB 1 . ipv4hint=2001:db8::1").is_err());

        // RFC 4034 DNSSEC presentation formats. Without them presigned zones cannot load, leaving
        // online signing as the only option. Wire bytes are checked against BIND.
        match pr("DNSKEY 256 3 13 AQIDBA==").expect("DNSKEY") {
            RData::Unknown(48, wire) => {
                assert_eq!(wire, vec![0x01, 0x00, 3, 13, 1, 2, 3, 4]);
            }
            other => panic!("DNSKEY 기대: {other:?}"),
        }
        match pr("CDNSKEY 257 3 13 AQIDBA==").expect("CDNSKEY") {
            RData::Unknown(60, wire) => assert_eq!(wire[..4], [0x01, 0x01, 3, 13]),
            other => panic!("CDNSKEY 기대: {other:?}"),
        }
        match pr("CDS 12345 13 2 0123").expect("CDS") {
            RData::Unknown(59, wire) => assert_eq!(wire, vec![0x30, 0x39, 13, 2, 0x01, 0x23]),
            other => panic!("CDS 기대: {other:?}"),
        }
        match pr("RRSIG A 13 3 3600 20260901000000 20260801000000 12345 sec.test. AQIDBA==")
            .expect("RRSIG")
        {
            RData::Unknown(46, wire) => {
                assert_eq!(wire[..2], [0, 1], "덮는 종류는 A(1)");
                assert_eq!(wire[2..4], [13, 3], "알고리즘과 라벨 수");
                assert_eq!(wire[4..8], 3600u32.to_be_bytes(), "원래 수명");
                assert_eq!(
                    u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]),
                    1_788_220_800,
                    "20260901000000은 1970년 기준 1788220800초"
                );
                assert_eq!(wire[16..18], [0x30, 0x39], "키 태그");
            }
            other => panic!("RRSIG 기대: {other:?}"),
        }
        match pr("NSEC next.sec.test. A AAAA RRSIG NSEC").expect("NSEC") {
            RData::Unknown(47, wire) => {
                // The bitmap follows the name: window 0, length 6, A(1) AAAA(28) RRSIG(46)
                // NSEC(47).
                let bitmap = &wire[wire.len() - 8..];
                assert_eq!(bitmap, [0x00, 0x06, 0x40, 0x00, 0x00, 0x08, 0x00, 0x03]);
            }
            other => panic!("NSEC 기대: {other:?}"),
        }
        match pr("NSEC3PARAM 1 0 0 aabbcc").expect("NSEC3PARAM") {
            RData::Unknown(51, wire) => {
                assert_eq!(wire, vec![1, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc]);
            }
            other => panic!("NSEC3PARAM 기대: {other:?}"),
        }
        match pr("NSEC3PARAM 1 0 0 -").expect("소금 없음") {
            RData::Unknown(51, wire) => assert_eq!(wire, vec![1, 0, 0, 0, 0]),
            other => panic!("NSEC3PARAM 기대: {other:?}"),
        }
        match pr("NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T A RRSIG").expect("NSEC3") {
            RData::Unknown(50, wire) => {
                assert_eq!(wire[..5], [1, 1, 0, 0, 3], "해시·플래그·반복·소금 길이");
                assert_eq!(wire[8], 20, "SHA-1 해시는 20바이트");
                assert_eq!(wire[9..11], [0x66, 0x6f], "base32hex를 푼 앞 두 바이트");
                assert_eq!(wire[wire.len() - 8..], [0, 6, 0x40, 0, 0, 0, 0, 2]);
            }
            other => panic!("NSEC3 기대: {other:?}"),
        }
        // A hash has one spelling, as the validator reads it: no padding, no stray bits.
        assert!(pr("NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5T= A").is_err());
        assert!(pr("NSEC3 1 1 0 aabbcc CPNMU0BE4E8O6PJ9RGCSNJ4EJ6A6AL5 A").is_err());
        // Unknown types must go into the bitmap as TYPEnnn.
        assert!(pr("NSEC next.sec.test. A TYPE300").is_ok());
        assert!(pr("DNSKEY 256 3 13 !!!not-base64!!!").is_err());
        assert!(pr("RRSIG A 13 3 3600 20261301000000 20260801000000 1 . AQ==").is_err());

        match pr("DS 3643 13 2 20e3e957e3b70393").unwrap() {
            RData::Unknown(43, wire) => {
                assert_eq!(&wire[0..2], &3643u16.to_be_bytes());
                assert_eq!(wire[2], 13);
                assert_eq!(wire[3], 2);
                assert_eq!(
                    &wire[4..],
                    &[0x20, 0xe3, 0xe9, 0x57, 0xe3, 0xb7, 0x03, 0x93]
                );
            }
            other => panic!("DS를 TYPE43 opaque로 기대: {other:?}"),
        }
        assert!(pr("DS 3643 13 2").is_err(), "다이제스트 누락 거부");
        assert!(pr("DS 3643 13 2 zz").is_err(), "16진수 오류 거부");
    }

    /// Zone text can be uploaded through the control plane, so this parser sits on a trust
    /// boundary.
    #[test]
    fn parser_no_panic_on_garbage() {
        let mut seed: u32 = 0x2545_f491;
        let mut rng = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        const CH: &[u8] = b"abcXYZ0123 .@\t\n\";()$ORIGIN TTLINSOAANSAAA*";
        for _ in 0..3000 {
            let len = (rng() % 160) as usize;
            let s: String = (0..len)
                .map(|_| CH[(rng() as usize) % CH.len()] as char)
                .collect();
            let _ = parse_zone(&s, "example.com");
        }

        for t in [
            "",
            "@ IN",
            "$ORIGIN",
            "$TTL",
            "x IN A",
            "@ IN SOA",
            "( ( (",
            "\"unterminated",
            "@ IN A 999.999.999.999",
            "@ 99999999999999999999 IN A 1.2.3.4",
        ] {
            let _ = parse_zone(t, "example.com");
        }
    }
}
