//! DHCPv6 messages (RFC 9915), their options, and the DUIDs they carry.

use std::net::Ipv6Addr;

/// 2-byte DUID type plus at least a 1-byte identifier.
const MIN_DUID_LEN: usize = 3;
/// 2-byte DUID type plus at most a 128-byte identifier.
pub const MAX_DUID_LEN: usize = 130;
/// Without extension headers.
pub(super) const MAX_STANDARD_IPV6_UDP_PAYLOAD: usize = u16::MAX as usize - 8;
/// One byte past the largest standard payload, to tell an oversized datagram apart.
pub(super) const DHCP6_RECV_CAPACITY: usize = MAX_STANDARD_IPV6_UDP_PAYLOAD + 1;
/// An IA_NA holding one address, outer TLV included.
const ADDRESS_IA_LEN: usize = 4 + 12 + 4 + 24;
/// Holds DUIDs of the usual kinds, two DNS servers and an address without growing.
const USUAL_REPLY_LEN: usize = 128;

pub(super) const SOLICIT: u8 = 1;
pub(super) const ADVERTISE: u8 = 2;
pub(super) const REQUEST: u8 = 3;
pub(super) const CONFIRM: u8 = 4;
pub(super) const RENEW: u8 = 5;
pub(super) const REBIND: u8 = 6;
pub(super) const REPLY: u8 = 7;
pub(super) const RELEASE: u8 = 8;
pub(super) const DECLINE: u8 = 9;
pub(super) const INFORMATION_REQUEST: u8 = 11;

pub(super) const OPT_CLIENT_ID: u16 = 1;
pub(super) const OPT_SERVER_ID: u16 = 2;
pub(super) const OPT_IA_NA: u16 = 3;
pub(super) const OPT_IA_TA: u16 = 4;
pub(super) const OPT_IA_ADDR: u16 = 5;
pub(super) const OPT_ORO: u16 = 6;
pub(super) const OPT_STATUS_CODE: u16 = 13;
pub(super) const OPT_DNS_SERVERS: u16 = 23;
pub(super) const OPT_IA_PD: u16 = 25;

pub(super) const STATUS_SUCCESS: u16 = 0;
pub(super) const STATUS_NO_ADDRS_AVAIL: u16 = 2;
pub(super) const STATUS_NO_BINDING: u16 = 3;
pub(super) const STATUS_NOT_ON_LINK: u16 = 4;

/// Type plus identifier length within the RFC 9915 range.
pub fn valid_duid(duid: &[u8]) -> bool {
    (MIN_DUID_LEN..=MAX_DUID_LEN).contains(&duid.len())
}

/// Seeded from the hardware address.
pub fn make_server_duid(seed: &[u8; 6]) -> Vec<u8> {
    let mut d = Vec::with_capacity(10);
    d.extend_from_slice(&3u16.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(seed);
    d
}

/// Options in order. One that is cut short comes as `None` and is the last.
pub(super) struct Options<'a>(pub(super) &'a [u8]);

impl<'a> Iterator for Options<'a> {
    type Item = Option<(u16, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let bytes = std::mem::take(&mut self.0);
        Some(split_option(bytes).map(|(option, rest)| {
            self.0 = rest;
            option
        }))
    }
}

/// The first option and the bytes after it.
fn split_option(bytes: &[u8]) -> Option<((u16, &[u8]), &[u8])> {
    let (&[code, code_low, len, len_low], rest) = bytes.split_first_chunk()?;
    let len = u16::from_be_bytes([len, len_low]);
    let (data, rest) = rest.split_at_checked(len.into())?;
    Some(((u16::from_be_bytes([code, code_low]), data), rest))
}

/// A malformed ORO asks for nothing. It only shapes the reply, so the message is still answered.
fn oro_lists(oro: &[u8], code: u16) -> bool {
    oro.len() % 2 == 0
        && oro
            .chunks_exact(2)
            .any(|pair| u16::from_be_bytes([pair[0], pair[1]]) == code)
}

/// The messages this server answers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Solicit,
    Request,
    Confirm,
    Renew,
    Rebind,
    Release,
    Decline,
    InformationRequest,
}

impl Kind {
    fn of(message_type: u8) -> Option<Self> {
        Some(match message_type {
            SOLICIT => Self::Solicit,
            REQUEST => Self::Request,
            CONFIRM => Self::Confirm,
            RENEW => Self::Renew,
            REBIND => Self::Rebind,
            RELEASE => Self::Release,
            DECLINE => Self::Decline,
            INFORMATION_REQUEST => Self::InformationRequest,
            _ => return None,
        })
    }
}

/// A client message, read in place.
pub(super) struct Request<'a> {
    pub(super) kind: Kind,
    pub(super) txid: [u8; 3],
    pub(super) client_id: Option<&'a [u8]>,
    pub(super) server_id: Option<&'a [u8]>,
    /// How many IA_NAs it carries. No two have the same IAID.
    pub(super) ia_count: usize,
    /// Whether it carries an IA_TA or an IA_PD.
    pub(super) has_other_ias: bool,
    /// Whether its ORO asks for DNR options.
    pub(super) wants_dnr: bool,
    options: &'a [u8],
}

impl<'a> Request<'a> {
    /// An option longer than the remaining bytes rejects the whole message; accepting up to there
    /// would treat a truncated request as complete.
    pub(super) fn parse(datagram: &'a [u8]) -> Option<Self> {
        if datagram.len() > MAX_STANDARD_IPV6_UDP_PAYLOAD {
            return None;
        }
        let (&[kind, txid @ ..], options) = datagram.split_first_chunk::<4>()?;
        let mut request = Self {
            kind: Kind::of(kind)?,
            txid,
            client_id: None,
            server_id: None,
            ia_count: 0,
            has_other_ias: false,
            wants_dnr: false,
            options,
        };
        for option in Options(options) {
            let (code, data) = option?;
            match code {
                OPT_CLIENT_ID => read_once(&mut request.client_id, data)?,
                OPT_SERVER_ID => read_once(&mut request.server_id, data)?,
                OPT_IA_NA => {
                    IaNa::parse(data)?;
                    request.ia_count += 1;
                }
                OPT_IA_TA | OPT_IA_PD => request.has_other_ias = true,
                OPT_ORO => request.wants_dnr |= oro_lists(data, crate::dnr::OPTION_V6_DNR),
                _ => {}
            }
        }
        (!request.repeats_an_iaid()).then_some(request)
    }

    pub(super) fn ias(&self) -> impl Iterator<Item = IaNa<'a>> {
        Options(self.options)
            .flatten()
            .filter(|(code, _)| *code == OPT_IA_NA)
            .filter_map(|(_, data)| IaNa::parse(data))
    }

    fn repeats_an_iaid(&self) -> bool {
        if self.ia_count < 2 {
            return false;
        }
        let mut iaids: Vec<_> = self.ias().map(|ia| ia.iaid).collect();
        iaids.sort_unstable();
        iaids.windows(2).any(|pair| pair[0] == pair[1])
    }
}

/// `None` for an invalid DUID, or one after another.
fn read_once<'a>(id: &mut Option<&'a [u8]>, duid: &'a [u8]) -> Option<()> {
    (valid_duid(duid) && id.replace(duid).is_none()).then_some(())
}

/// An IA_NA whose options are complete.
pub(super) struct IaNa<'a> {
    pub(super) iaid: [u8; 4],
    options: &'a [u8],
}

impl<'a> IaNa<'a> {
    pub(super) fn parse(data: &'a [u8]) -> Option<Self> {
        let (&iaid, rest) = data.split_first_chunk()?;
        // T1 and T2, which the server decides.
        let options = rest.get(8..)?;
        for option in Options(options) {
            let (code, data) = option?;
            // The address and its two lifetimes come before the options of an IA Address.
            if code == OPT_IA_ADDR && Options(data.get(24..)?).any(|nested| nested.is_none()) {
                return None;
            }
        }
        Some(Self { iaid, options })
    }

    pub(super) fn addresses(&self) -> impl Iterator<Item = u128> + 'a {
        Options(self.options)
            .flatten()
            .filter(|(code, _)| *code == OPT_IA_ADDR)
            .filter_map(|(_, data)| data.first_chunk())
            .map(|address| u128::from_be_bytes(*address))
    }
}

/// The client's DUID in a Reply, with the IAID and address of each lease the Reply gives.
pub(super) fn leases_in(
    reply: &[u8],
) -> Option<(&[u8], impl Iterator<Item = ([u8; 4], u128)> + '_)> {
    let (&[kind, ..], options) = reply.split_first_chunk::<4>()?;
    if kind != REPLY {
        return None;
    }
    let (_, duid) = Options(options)
        .flatten()
        .find(|(code, _)| *code == OPT_CLIENT_ID)?;
    let leases = Options(options)
        .flatten()
        .filter(|(code, _)| *code == OPT_IA_NA)
        .filter_map(|(_, data)| IaNa::parse(data))
        .flat_map(|ia| {
            let iaid = ia.iaid;
            ia.addresses().map(move |ip| (iaid, ip))
        });
    Some((duid, leases))
}

/// A reply as far as it is written.
pub(super) struct Reply(Vec<u8>);

impl Reply {
    pub(super) fn new(message_type: u8, txid: [u8; 3]) -> Self {
        let mut reply = Vec::with_capacity(USUAL_REPLY_LEN);
        reply.push(message_type);
        reply.extend_from_slice(&txid);
        Self(reply)
    }

    fn header(&mut self, code: u16, len: u16) {
        self.0.extend_from_slice(&code.to_be_bytes());
        self.0.extend_from_slice(&len.to_be_bytes());
    }

    /// `None` when the data is too long for an option.
    pub(super) fn option(&mut self, code: u16, data: &[u8]) -> Option<()> {
        self.header(code, u16::try_from(data.len()).ok()?);
        self.0.extend_from_slice(data);
        Some(())
    }

    /// `None` when they are too many for an option.
    pub(super) fn dns_servers(&mut self, servers: &[Ipv6Addr]) -> Option<()> {
        self.header(OPT_DNS_SERVERS, u16::try_from(16 * servers.len()).ok()?);
        for server in servers {
            self.0.extend_from_slice(&server.octets());
        }
        Some(())
    }

    /// Makes room for IAs with an address each. `None` when a UDP payload cannot hold them.
    pub(super) fn reserve_ias(&mut self, count: usize) -> Option<()> {
        let room = MAX_STANDARD_IPV6_UDP_PAYLOAD.checked_sub(self.0.len())?;
        if room / ADDRESS_IA_LEN < count {
            return None;
        }
        self.0.reserve(count * ADDRESS_IA_LEN);
        Some(())
    }

    pub(super) fn ia_address(&mut self, iaid: [u8; 4], timers: (u32, u32), ip: u128, lease: u32) {
        self.header(OPT_IA_NA, 12 + 4 + 24);
        self.0.extend_from_slice(&iaid);
        self.0.extend_from_slice(&timers.0.to_be_bytes());
        self.0.extend_from_slice(&timers.1.to_be_bytes());
        self.header(OPT_IA_ADDR, 24);
        self.0.extend_from_slice(&ip.to_be_bytes());
        self.0.extend_from_slice(&lease.to_be_bytes());
        self.0.extend_from_slice(&lease.to_be_bytes());
    }

    /// Instead of an address.
    pub(super) fn ia_status(&mut self, iaid: [u8; 4], status: u16) {
        self.header(OPT_IA_NA, 12 + 4 + 2);
        self.0.extend_from_slice(&iaid);
        self.0.extend_from_slice(&[0; 8]);
        self.header(OPT_STATUS_CODE, 2);
        self.0.extend_from_slice(&status.to_be_bytes());
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp6/message.rs"]
mod tests;
