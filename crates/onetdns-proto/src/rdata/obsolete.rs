use crate::name::Name;
use crate::wire::Reader;
use crate::{ProtoError, RecordType};

#[derive(Clone, Copy)]
enum Field {
    Fixed(usize),
    Name,
    Rest,
}

struct Layout {
    fields: &'static [Field],
    lowercase: bool,
}

/// MD, MF, MB, MG, MR, MINFO, RP, AFSDB, RT, NSAP-PTR, SIG, NXT, PX and KX.
fn layout(rtype: RecordType) -> Option<Layout> {
    use Field::{Fixed, Name, Rest};
    let fields: &'static [Field] = match rtype.0 {
        3 | 4 | 7 | 8 | 9 | 23 => &[Name],
        14 | 17 => &[Name, Name],
        18 | 21 | 36 => &[Fixed(2), Name],
        // Type covered, algorithm, labels, original TTL, expiration, inception and key tag.
        24 => &[Fixed(18), Name, Rest],
        26 => &[Fixed(2), Name, Name],
        30 => &[Name, Rest],
        _ => return None,
    };
    Some(Layout {
        fields,
        lowercase: rtype.0 != 23,
    })
}

pub(super) fn expand(
    rtype: RecordType,
    r: &mut Reader,
    rdlen: usize,
    name: impl Fn(&mut Reader) -> Result<Name, ProtoError>,
) -> Option<Result<Vec<u8>, ProtoError>> {
    let fields = layout(rtype)?.fields;
    Some(expand_fields(fields, r, rdlen, name))
}

fn expand_fields(
    fields: &[Field],
    r: &mut Reader,
    rdlen: usize,
    name: impl Fn(&mut Reader) -> Result<Name, ProtoError>,
) -> Result<Vec<u8>, ProtoError> {
    let end = r.pos + rdlen;
    let mut out = Vec::with_capacity(rdlen);
    for field in fields {
        match *field {
            Field::Fixed(len) => out.extend_from_slice(r.bytes(len)?),
            Field::Name => out.extend_from_slice(name(r)?.as_uncompressed_wire()),
            Field::Rest => out.extend_from_slice(r.bytes(end.saturating_sub(r.pos))?),
        }
    }
    if out.len() > usize::from(u16::MAX) {
        return Err(ProtoError::Message(
            "RDATA outgrows 65535 bytes once its names are written out".into(),
        ));
    }
    Ok(out)
}

pub fn canonical(rtype: RecordType, rdata: &[u8]) -> Option<Vec<u8>> {
    let layout = layout(rtype).filter(|layout| layout.lowercase)?;
    let mut r = Reader::new(rdata);
    let mut out = Vec::with_capacity(rdata.len());
    for field in layout.fields {
        match *field {
            Field::Fixed(len) => out.extend_from_slice(r.bytes(len).ok()?),
            // A length octet is at most 63, below every letter.
            Field::Name => out.extend(
                Name::parse_uncompressed(&mut r)
                    .ok()?
                    .as_uncompressed_wire()
                    .iter()
                    .map(u8::to_ascii_lowercase),
            ),
            Field::Rest => out.extend_from_slice(r.bytes(r.remaining()).ok()?),
        }
    }
    (r.remaining() == 0).then_some(out)
}
