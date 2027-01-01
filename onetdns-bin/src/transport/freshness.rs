use onetdns_proto::walk::{record_at, skip_questions};
use onetdns_proto::RecordType;

/// RFC 8484. Without it, caches would guess a lifetime past the TTL.
pub(super) fn http_freshness_secs(wire: &[u8]) -> u32 {
    shortest_life(wire).unwrap_or(0)
}

fn shortest_life(wire: &[u8]) -> Option<u32> {
    let [_, _, _, _, _, _, a0, a1, n0, n1, ..] = *wire else {
        return None;
    };
    let answers = u32::from(u16::from_be_bytes([a0, a1]));
    let authorities = u32::from(u16::from_be_bytes([n0, n1]));
    let mut pos = skip_questions(wire)?;
    let mut shortest = None;
    for at in 0..answers + authorities {
        let (record, end) = record_at(wire, pos)?;
        pos = end;
        let mut life = record.ttl;
        if at >= answers {
            if record.rtype != RecordType::SOA {
                continue;
            }
            life = life.min(u32::from_be_bytes(*record.rdata.last_chunk()?));
        }
        shortest = Some(shortest.map_or(life, |shortest: u32| shortest.min(life)));
    }
    shortest
}

#[cfg(test)]
#[path = "../../tests/unit/transport/freshness.rs"]
mod tests;
