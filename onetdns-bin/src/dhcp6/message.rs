//! DHCPv6 messages (RFC 9915), their options, and the DUIDs they carry.

use std::net::Ipv6Addr;

/// 2-byte DUID type plus at least a 1-byte identifier.
const MIN_DUID_LEN: usize = 3;
/// 2-byte DUID type plus at most a 128-byte identifier.
pub(super) const MAX_DUID_LEN: usize = 130;
/// Without extension headers.
pub(super) const MAX_STANDARD_IPV6_UDP_PAYLOAD: usize = u16::MAX as usize - 8;
/// One byte past the largest standard payload, to tell an oversized datagram apart.
pub(super) const DHCP6_RECV_CAPACITY: usize = MAX_STANDARD_IPV6_UDP_PAYLOAD + 1;
/// An IA_NA holding one address, outer TLV included.
pub(super) const IA_NA_ADDRESS_RESPONSE_WIRE_LEN: usize = 4 + 12 + 4 + 24;
/// Upper bound before the fixed response options are subtracted.
const MAX_RESPONSE_IA_COUNT: usize =
    (MAX_STANDARD_IPV6_UDP_PAYLOAD - 4) / IA_NA_ADDRESS_RESPONSE_WIRE_LEN;

/// Type plus identifier length within the RFC 9915 range.
pub fn valid_duid(duid: &[u8]) -> bool {
    (MIN_DUID_LEN..=MAX_DUID_LEN).contains(&duid.len())
}

/// Only complete datagrams within the standard UDP length reach the parser.
pub(super) fn standard_dhcp6_datagram_len(received: usize) -> Option<usize> {
    (received <= MAX_STANDARD_IPV6_UDP_PAYLOAD).then_some(received)
}

pub const SOLICIT: u8 = 1;
pub const ADVERTISE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const RENEW: u8 = 5;
pub const REPLY: u8 = 7;
pub const RELEASE: u8 = 8;
pub const INFORMATION_REQUEST: u8 = 11;

pub const OPT_CLIENT_ID: u16 = 1;
pub const OPT_SERVER_ID: u16 = 2;
pub const OPT_IA_NA: u16 = 3;
pub const OPT_IA_ADDR: u16 = 5;
pub(super) const OPT_IA_TA: u16 = 4;
pub(super) const OPT_ORO: u16 = 6;
pub(super) const OPT_IA_PD: u16 = 25;
pub const OPT_STATUS_CODE: u16 = 13;
pub const OPT_DNS_SERVERS: u16 = 23;

pub(super) const STATUS_SUCCESS: u16 = 0;
pub(super) const STATUS_NO_BINDING: u16 = 3;
pub(super) const STATUS_NO_ADDRS_AVAIL: u16 = 2;

#[derive(Debug, Clone)]
pub struct Dhcp6Message {
    pub msg_type: u8,
    pub txid: [u8; 3],
    pub options: Vec<(u16, Vec<u8>)>,
}

impl Dhcp6Message {
    /// An option longer than the remaining bytes rejects the whole message; accepting up to there
    /// would treat a truncated request as complete.
    pub fn parse(buf: &[u8]) -> Option<Dhcp6Message> {
        if buf.len() < 4 {
            return None;
        }
        let msg_type = buf[0];
        let txid = [buf[1], buf[2], buf[3]];
        let mut options = Vec::new();
        let mut ia_count = 0usize;
        let mut seen_client_id = false;
        let mut seen_server_id = false;
        let mut requests_dnr = false;
        let mut other_ia = false;
        let mut i = 4;
        while i < buf.len() {
            if buf.len() - i < 4 {
                return None;
            }
            let code = u16::from_be_bytes([buf[i], buf[i + 1]]);
            let len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            i += 4;
            let end = i.checked_add(len)?;
            if end > buf.len() {
                return None;
            }
            match code {
                OPT_CLIENT_ID => {
                    if seen_client_id || !valid_duid(&buf[i..end]) {
                        return None;
                    }
                    seen_client_id = true;
                    options.push((code, buf[i..end].to_vec()));
                }
                OPT_SERVER_ID => {
                    if seen_server_id || !valid_duid(&buf[i..end]) {
                        return None;
                    }
                    seen_server_id = true;
                    options.push((code, buf[i..end].to_vec()));
                }
                OPT_IA_NA => {
                    ia_count = ia_count.checked_add(1)?;
                    if ia_count > MAX_RESPONSE_IA_COUNT {
                        return None;
                    }
                    options.push((code, buf[i..end].to_vec()));
                }
                OPT_IA_TA | OPT_IA_PD if !other_ia => {
                    other_ia = true;
                    options.push((code, Vec::new()));
                }
                // Kept only as far as a reply reads it, and once, so a flood of them allocates
                // once.
                OPT_ORO if !requests_dnr && oro_lists(&buf[i..end], crate::dnr::OPTION_V6_DNR) => {
                    requests_dnr = true;
                    options.push((OPT_ORO, crate::dnr::OPTION_V6_DNR.to_be_bytes().to_vec()));
                }
                _ => {}
            }
            i = end;
        }
        Some(Dhcp6Message {
            msg_type,
            txid,
            options,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(4);
        b.push(self.msg_type);
        b.extend_from_slice(&self.txid);
        for (code, data) in &self.options {
            let Ok(len) = u16::try_from(data.len()) else {
                continue;
            };
            b.extend_from_slice(&code.to_be_bytes());
            b.extend_from_slice(&len.to_be_bytes());
            b.extend_from_slice(data);
        }
        b
    }

    /// None when absent or repeated.
    pub(super) fn option(&self, code: u16) -> Option<&[u8]> {
        let mut matching = self.options.iter().filter(|(c, _)| *c == code);
        let value = matching.next()?.1.as_slice();
        matching.next().is_none().then_some(value)
    }
}

/// A malformed ORO asks for nothing. It only shapes the reply, so the message is still answered.
pub(super) fn oro_lists(oro: &[u8], code: u16) -> bool {
    oro.len() % 2 == 0
        && oro
            .chunks_exact(2)
            .any(|pair| u16::from_be_bytes([pair[0], pair[1]]) == code)
}

/// Checks the length bounds of a run of sub-options.
fn valid_nested_options(mut options: &[u8]) -> bool {
    while !options.is_empty() {
        if options.len() < 4 {
            return false;
        }
        let len = u16::from_be_bytes([options[2], options[3]]) as usize;
        let Some(end) = 4usize.checked_add(len) else {
            return false;
        };
        if end > options.len() {
            return false;
        }
        options = &options[end..];
    }
    true
}

/// Validated and borrowed.
pub(super) struct ParsedIaNa<'a> {
    pub(super) iaid: [u8; 4],
    pub(super) options: &'a [u8],
}

impl ParsedIaNa<'_> {
    /// Responses assign one address per IA.
    pub(super) fn first_address(&self) -> Option<u128> {
        let mut options = self.options;
        while !options.is_empty() {
            let code = u16::from_be_bytes([options[0], options[1]]);
            let len = u16::from_be_bytes([options[2], options[3]]) as usize;
            let end = 4 + len;
            if code == OPT_IA_ADDR {
                return Some(u128::from_be_bytes(
                    options[4..20].try_into().expect("IAADDR was validated"),
                ));
            }
            options = &options[end..];
        }
        None
    }

    /// Without allocating.
    pub(super) fn contains_address(&self, expected: u128) -> bool {
        let mut options = self.options;
        while !options.is_empty() {
            let code = u16::from_be_bytes([options[0], options[1]]);
            let len = u16::from_be_bytes([options[2], options[3]]) as usize;
            let end = 4 + len;
            if code == OPT_IA_ADDR
                && u128::from_be_bytes(options[4..20].try_into().expect("IAADDR was validated"))
                    == expected
            {
                return true;
            }
            options = &options[end..];
        }
        false
    }
}

/// Validates the IA_NA and every IAADDR in it, without allocating.
pub(super) fn parse_ia_na(ia_na: &[u8]) -> Option<ParsedIaNa<'_>> {
    if ia_na.len() < 12 {
        return None;
    }
    let iaid = [ia_na[0], ia_na[1], ia_na[2], ia_na[3]];
    let mut options = &ia_na[12..];
    while !options.is_empty() {
        if options.len() < 4 {
            return None;
        }
        let code = u16::from_be_bytes([options[0], options[1]]);
        let len = u16::from_be_bytes([options[2], options[3]]) as usize;
        let end = 4usize.checked_add(len)?;
        if end > options.len() {
            return None;
        }
        let data = &options[4..end];
        if code == OPT_IA_ADDR && (data.len() < 24 || !valid_nested_options(&data[24..])) {
            return None;
        }
        options = &options[end..];
    }
    Some(ParsedIaNa {
        iaid,
        options: &ia_na[12..],
    })
}

pub(super) fn ia_addr_option(addr: Ipv6Addr, pref: u32, valid: u32) -> Vec<u8> {
    let mut d = Vec::with_capacity(24);
    d.extend_from_slice(&addr.octets());
    d.extend_from_slice(&pref.to_be_bytes());
    d.extend_from_slice(&valid.to_be_bytes());
    let mut o = Vec::with_capacity(28);
    o.extend_from_slice(&OPT_IA_ADDR.to_be_bytes());
    let len = u16::try_from(d.len()).expect("IAADDR option length must fit in a 16-bit integer");
    o.extend_from_slice(&len.to_be_bytes());
    o.extend_from_slice(&d);
    o
}

/// Carries T1, T2, and the address.
pub(super) fn ia_na_option(
    iaid: [u8; 4],
    t1: u32,
    t2: u32,
    addr: Ipv6Addr,
    lease: u32,
) -> (u16, Vec<u8>) {
    let mut d = Vec::new();
    d.extend_from_slice(&iaid);
    d.extend_from_slice(&t1.to_be_bytes());
    d.extend_from_slice(&t2.to_be_bytes());
    d.extend_from_slice(&ia_addr_option(addr, lease, lease));
    (OPT_IA_NA, d)
}

/// Fixed size, without a message string.
pub(super) fn status_option(code: u16) -> (u16, Vec<u8>) {
    (OPT_STATUS_CODE, code.to_be_bytes().to_vec())
}

/// IA_NA response with a per-IA status instead of an address.
pub(super) fn ia_na_status_option(iaid: [u8; 4], code: u16) -> (u16, Vec<u8>) {
    let mut data = Vec::with_capacity(18);
    data.extend_from_slice(&iaid);
    data.extend_from_slice(&[0; 8]);
    data.extend_from_slice(&OPT_STATUS_CODE.to_be_bytes());
    data.extend_from_slice(&2u16.to_be_bytes());
    data.extend_from_slice(&code.to_be_bytes());
    (OPT_IA_NA, data)
}

/// Seeded from the hardware address.
pub fn make_server_duid(seed: &[u8; 6]) -> Vec<u8> {
    let mut d = Vec::with_capacity(10);
    d.extend_from_slice(&3u16.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(seed);
    d
}

#[cfg(test)]
mod tests;
