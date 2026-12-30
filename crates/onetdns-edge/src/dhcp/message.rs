//! DHCPv4 messages (RFC 2131, RFC 2132): the BOOTP header, its options, and the client
//! identity they carry.

use std::net::Ipv4Addr;

use onetdns_core::{from_hex, from_hex_array, push_hex};

/// The DHCP magic cookie, which starts the options.
pub(super) const MAGIC: [u8; 4] = [99, 130, 83, 99];

/// Length of the fixed BOOTP header.
pub(super) const FIXED_LEN: usize = 236;
/// Largest UDP payload a standard IPv4 datagram carries.
const MAX_STANDARD_IPV4_UDP_PAYLOAD: usize = u16::MAX as usize - 20 - 8;
/// One byte over the limit, so an oversized datagram is seen as such instead of cut to fit.
pub(super) const DHCP4_RECV_CAPACITY: usize = MAX_STANDARD_IPV4_UDP_PAYLOAD + 1;

pub(super) const BROADCAST_FLAG: u16 = 0x8000;
const SNAME_RANGE: std::ops::Range<usize> = 44..108;
const FILE_RANGE: std::ops::Range<usize> = 108..236;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const DECLINE: u8 = 4;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;
pub const RELEASE: u8 = 7;

pub const OPT_SUBNET_MASK: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS: u8 = 6;
pub const OPT_REQUESTED_IP: u8 = 50;
pub const OPT_HOSTNAME: u8 = 12;
pub const OPT_LEASE_TIME: u8 = 51;
const OPT_OVERLOAD: u8 = 52;
pub const OPT_MSG_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub(super) const OPT_PARAMETER_REQUEST_LIST: u8 = 55;
pub(super) const OPT_MAX_MESSAGE_SIZE: u8 = 57;
pub const OPT_CLIENT_ID: u8 = 61;
pub const OPT_DOMAIN_NAME: u8 = 15;
pub const OPT_TFTP_SERVER_NAME: u8 = 66;
pub const OPT_BOOTFILE: u8 = 67;
pub const OPT_END: u8 = 255;

pub(super) fn standard_dhcp4_datagram_len(received: usize) -> Option<usize> {
    (received <= MAX_STANDARD_IPV4_UDP_PAYLOAD).then_some(received)
}

/// Longest value, after joining fragments, of an option this server keeps whole; `None` for the
/// rest.
fn retained_option_limit(code: u8) -> Option<usize> {
    match code {
        OPT_OVERLOAD | OPT_MSG_TYPE => Some(1),
        OPT_REQUESTED_IP | OPT_SERVER_ID => Some(4),
        OPT_HOSTNAME | OPT_CLIENT_ID => Some(255),
        _ => None,
    }
}

/// Appends an RFC 3396 fragment to the single buffer kept per option code.
fn append_option_fragment(
    options: &mut Vec<(u8, Vec<u8>)>,
    code: u8,
    value: &[u8],
    limit: usize,
) -> Option<()> {
    if let Some((_, aggregate)) = options.iter_mut().find(|(stored, _)| *stored == code) {
        let new_len = aggregate.len().checked_add(value.len())?;
        if new_len > limit {
            return None;
        }
        aggregate.extend_from_slice(value);
    } else {
        if value.len() > limit {
            return None;
        }
        options.push((code, value.to_vec()));
    }
    Some(())
}

/// Checks a whole option field and keeps only the supported options, in RFC 3396 order.
fn scan_option_field(
    field: &[u8],
    allow_overload: bool,
    options: &mut Vec<(u8, Vec<u8>)>,
) -> Option<()> {
    let mut offset = 0usize;
    while offset < field.len() {
        let code = field[offset];
        if code == OPT_END {
            return field[offset + 1..]
                .iter()
                .all(|byte| *byte == 0)
                .then_some(());
        }
        if code == 0 {
            offset += 1;
            continue;
        }
        let len = usize::from(*field.get(offset + 1)?);
        let end = offset.checked_add(2)?.checked_add(len)?;
        let value = field.get(offset + 2..end)?;
        if code == OPT_OVERLOAD && !allow_overload {
            return None;
        }
        match code {
            // Kept only as whether it lists DNR, so no length or repetition refuses the message
            // or grows the buffer.
            OPT_PARAMETER_REQUEST_LIST => {
                if value.contains(&crate::dnr::OPTION_V4_DNR)
                    && !options.iter().any(|(kept, _)| *kept == code)
                {
                    options.push((code, vec![crate::dnr::OPTION_V4_DNR]));
                }
            }
            // Past two bytes the size is malformed and reads as absent, so it stops growing there.
            OPT_MAX_MESSAGE_SIZE => match options.iter_mut().find(|(kept, _)| *kept == code) {
                Some((_, kept)) => kept.extend(value.iter().take(3 - kept.len())),
                None => options.push((code, value.iter().take(3).copied().collect())),
            },
            _ => {
                if let Some(limit) = retained_option_limit(code) {
                    append_option_fragment(options, code, value, limit)?;
                }
            }
        }
        offset = end;
    }
    None
}

/// Checks each kept option's length once its fragments are joined.
fn retained_options_are_valid(options: &[(u8, Vec<u8>)]) -> bool {
    options.iter().all(|(code, value)| match *code {
        OPT_REQUESTED_IP | OPT_SERVER_ID => value.len() == 4,
        OPT_HOSTNAME => !value.is_empty(),
        OPT_CLIENT_ID => (2..=255).contains(&value.len()),
        OPT_OVERLOAD => value.len() == 1 && matches!(value[0], 1..=3),
        OPT_MSG_TYPE => value.len() == 1,
        // They only shape the reply, so a malformed value must not cost the client its address.
        OPT_PARAMETER_REQUEST_LIST | OPT_MAX_MESSAGE_SIZE => true,
        _ => false,
    })
}

#[derive(Debug, Clone)]
pub struct DhcpMessage {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    /// Next server, for network boot.
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,

    pub chaddr: [u8; 6],
    /// Option 61. When absent, `chaddr` identifies the client.
    pub(super) client_identifier: Option<std::sync::Arc<[u8]>>,
    pub options: Vec<(u8, Vec<u8>)>,
}

impl DhcpMessage {
    /// Rejects the whole message when an option runs past the end: accepting what came before
    /// would treat a truncated request as complete.
    pub(crate) fn parse(buf: &[u8]) -> Option<DhcpMessage> {
        if buf.len() < FIXED_LEN + 4
            || buf.len() > MAX_STANDARD_IPV4_UDP_PAYLOAD
            || !matches!(buf[0], 1 | 2)
            || buf[1] != 1
            || buf[2] != 6
            || buf[FIXED_LEN..FIXED_LEN + 4] != MAGIC
        {
            return None;
        }
        let v4 = |o: usize| Ipv4Addr::new(buf[o], buf[o + 1], buf[o + 2], buf[o + 3]);
        let mut chaddr = [0u8; 6];
        chaddr.copy_from_slice(&buf[28..34]);
        let op = buf[0];
        let mut options = Vec::with_capacity(4);
        scan_option_field(&buf[FIXED_LEN + 4..], true, &mut options)?;

        let overload = options
            .iter()
            .find(|(code, _)| *code == OPT_OVERLOAD)
            .and_then(|(_, value)| (value.len() == 1).then_some(value[0]))
            .unwrap_or(0);
        if overload & 1 != 0 {
            scan_option_field(&buf[FILE_RANGE], false, &mut options)?;
        }
        if overload & 2 != 0 {
            scan_option_field(&buf[SNAME_RANGE], false, &mut options)?;
        }
        if !retained_options_are_valid(&options)
            || !options.iter().any(|(code, _)| *code == OPT_MSG_TYPE)
        {
            return None;
        }
        options.retain(|(code, _)| *code != OPT_OVERLOAD);
        let client_identifier = options
            .iter()
            .position(|(code, _)| *code == OPT_CLIENT_ID)
            .map(|index| std::sync::Arc::from(options.remove(index).1));
        Some(DhcpMessage {
            op,
            xid: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            flags: u16::from_be_bytes([buf[10], buf[11]]),
            ciaddr: v4(12),
            yiaddr: v4(16),
            siaddr: v4(20),
            giaddr: v4(24),
            chaddr,
            client_identifier,
            options,
        })
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; FIXED_LEN];
        b[0] = self.op;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[10..12].copy_from_slice(&self.flags.to_be_bytes());
        b[12..16].copy_from_slice(&self.ciaddr.octets());
        b[16..20].copy_from_slice(&self.yiaddr.octets());
        b[20..24].copy_from_slice(&self.siaddr.octets());
        b[24..28].copy_from_slice(&self.giaddr.octets());
        b[28..34].copy_from_slice(&self.chaddr);
        b.extend_from_slice(&MAGIC);
        if let Some(client_identifier) = &self.client_identifier {
            b.push(OPT_CLIENT_ID);
            b.push(
                u8::try_from(client_identifier.len())
                    .expect("The parser has already validated DHCP option lengths"),
            );
            b.extend_from_slice(client_identifier);
        }
        for (code, val) in &self.options {
            let Ok(len) = u8::try_from(val.len()) else {
                continue;
            };
            b.push(*code);
            b.push(len);
            b.extend_from_slice(val);
        }
        b.push(OPT_END);
        b
    }

    pub(crate) fn option(&self, code: u8) -> Option<&[u8]> {
        if code == OPT_CLIENT_ID {
            return self.client_identifier.as_deref();
        }
        self.options
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    pub(crate) fn msg_type(&self) -> Option<u8> {
        let value = self.option(OPT_MSG_TYPE)?;
        (value.len() == 1).then_some(value[0])
    }

    /// Option 12 without control characters and whitespace.
    pub(crate) fn hostname(&self) -> Option<String> {
        let raw = self.option(OPT_HOSTNAME)?;
        let s: String = std::str::from_utf8(raw)
            .ok()?
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();
        (!s.is_empty()).then_some(s)
    }

    pub(super) fn client_identity(&self) -> ClientIdentity {
        match &self.client_identifier {
            Some(value) => ClientIdentity::Opaque(value.clone()),
            None => ClientIdentity::Hardware(self.chaddr),
        }
    }
}

/// Only BOOTREQUESTs reach the option parser.
pub(super) fn parse_client_request(buf: &[u8]) -> Option<DhcpMessage> {
    if buf.first().copied() != Some(1) {
        return None;
    }
    DhcpMessage::parse(buf)
}

pub(super) fn opt_ipv4(v: &[u8]) -> Option<Ipv4Addr> {
    (v.len() == 4).then(|| Ipv4Addr::new(v[0], v[1], v[2], v[3]))
}

/// Safe to store in the space-separated state files.
pub fn valid_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .chars()
            .all(|character| !character.is_control() && !character.is_whitespace())
}

/// RFC 1035 caps a DNS label at 63 bytes.
const MAX_LABEL: usize = 63;

/// A name a lease answers to under the local domain, forward and reverse: one DNS label.
pub fn valid_host_label(value: &str) -> bool {
    value.len() <= MAX_LABEL && !value.contains('.') && valid_hostname(value)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// The one key a DHCPv4 binding belongs to.
pub enum ClientIdentity {
    /// `chaddr`, used when option 61 is absent.
    Hardware([u8; 6]),
    /// Option 61, kept as received.
    Opaque(std::sync::Arc<[u8]>),
}

impl ClientIdentity {
    /// The most heap one identity holds: an option 61 of 255 bytes after the counts of its `Arc`.
    pub(super) const MAX_HEAP: usize = 2 * size_of::<usize>() + 255;

    /// Lossless form shared by the state files, HA and the management API.
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        self.push_text(&mut text);
        text
    }

    pub(super) fn push_text(&self, out: &mut String) {
        match self {
            Self::Hardware(mac) => {
                out.push_str("mac:");
                push_hex(out, mac);
            }
            Self::Opaque(value) => {
                out.push_str("id:");
                push_hex(out, value);
            }
        }
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if let Some(value) = text.strip_prefix("mac:") {
            return from_hex_array(value).map(Self::Hardware);
        }
        let value = text.strip_prefix("id:")?;
        // Option 61 carries 2 to 255 bytes.
        if !(4..=510).contains(&value.len()) {
            return None;
        }
        from_hex(value).map(|bytes| Self::Opaque(std::sync::Arc::from(bytes)))
    }

    pub fn hardware(&self) -> Option<[u8; 6]> {
        match self {
            Self::Hardware(mac) => Some(*mac),
            Self::Opaque(_) => None,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp/message.rs"]
mod tests;
