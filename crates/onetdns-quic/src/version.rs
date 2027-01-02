use crate::packet::{LongHeader, VERSION_1};
use crate::sizes::MIN_INITIAL_DATAGRAM;

const NEGOTIATION: u32 = 0;

pub fn negotiate(datagram: &[u8], out: &mut Vec<u8>) -> Option<u32> {
    let header = LongHeader::parse(datagram)?;
    if datagram.len() < MIN_INITIAL_DATAGRAM || matches!(header.version, NEGOTIATION | VERSION_1) {
        return None;
    }
    out.clear();
    out.push(0xc0);
    out.extend_from_slice(&NEGOTIATION.to_be_bytes());
    for id in [header.scid, header.dcid] {
        out.push(id.len() as u8);
        out.extend_from_slice(id);
    }
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    Some(header.version)
}

pub(crate) fn refuses(datagram: &[u8], client: &[u8], server: &[u8]) -> bool {
    let Some(header) = LongHeader::parse(datagram) else {
        return false;
    };
    let (versions, cut) = header.rest.as_chunks::<4>();
    header.version == NEGOTIATION
        && (header.dcid, header.scid) == (client, server)
        && !versions.is_empty()
        && cut.is_empty()
        && !versions.contains(&VERSION_1.to_be_bytes())
}

#[cfg(test)]
#[path = "../tests/unit/version.rs"]
mod tests;
