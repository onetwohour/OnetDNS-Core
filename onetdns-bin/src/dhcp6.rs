//! DHCPv6 server that hands out addresses and announces this server as DNS. Leases persist to a
//! file, so a client keeps its address across restarts.
//!
//! The protocol has no authentication, so limits are the whole defense: without caps on client ID
//! length and lease count, made-up IDs could exhaust every address and all memory.

use crate::dhcp::FreeAddresses;
use onetdns_core::admission::shrink_if_sparse;
use onetdns_core::{from_hex, from_hex_array, push_hex, to_hex, unix_now};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// A file with another first line is not read.
const LEASE_HEADER: &str = "ONETDNS-DHCP6-LEASES-V1\n";
/// DUID, IAID, IP address and expiry, each with the byte after it.
const MAX_LINE: usize = (2 * MAX_DUID_LEN + 1) + 9 + 40 + 21;
/// A full lease file can be read back.
const MAX_PERSIST_FILE: u64 = (LEASE_HEADER.len() + MAX_LEASES * MAX_LINE) as u64;

const MAX_LEASES: usize = 100_000;

/// 2-byte DUID type plus at least a 1-byte identifier.
const MIN_DUID_LEN: usize = 3;
/// 2-byte DUID type plus at most a 128-byte identifier.
const MAX_DUID_LEN: usize = 130;
/// Without extension headers.
const MAX_STANDARD_IPV6_UDP_PAYLOAD: usize = u16::MAX as usize - 8;
/// One byte past the largest standard payload, to tell an oversized datagram apart.
const DHCP6_RECV_CAPACITY: usize = MAX_STANDARD_IPV6_UDP_PAYLOAD + 1;
/// An IA_NA holding one address, outer TLV included.
const IA_NA_ADDRESS_RESPONSE_WIRE_LEN: usize = 4 + 12 + 4 + 24;
/// Upper bound before the fixed response options are subtracted.
const MAX_RESPONSE_IA_COUNT: usize =
    (MAX_STANDARD_IPV6_UDP_PAYLOAD - 4) / IA_NA_ADDRESS_RESPONSE_WIRE_LEN;
/// Link-local group where directly attached clients find relays and servers.
const DHCP6_CLIENT_MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
/// How long an advertised address is kept for the IA.
const OFFER_SECS: u64 = 60;

/// Type plus identifier length within the RFC 9915 range.
pub(super) fn valid_duid(duid: &[u8]) -> bool {
    (MIN_DUID_LEN..=MAX_DUID_LEN).contains(&duid.len())
}

/// Only complete datagrams within the standard UDP length reach the parser.
fn standard_dhcp6_datagram_len(received: usize) -> Option<usize> {
    (received <= MAX_STANDARD_IPV6_UDP_PAYLOAD).then_some(received)
}

/// An identity association (IA) as the key of its binding: the client's DUID, then the IAID.
struct Ia {
    bytes: [u8; MAX_DUID_LEN + 4],
    len: usize,
}

impl Ia {
    /// `None` unless the DUID is valid.
    fn new(duid: &[u8], iaid: [u8; 4]) -> Option<Self> {
        if !valid_duid(duid) {
            return None;
        }
        let len = duid.len() + iaid.len();
        let mut bytes = [0; MAX_DUID_LEN + 4];
        bytes[..duid.len()].copy_from_slice(duid);
        bytes[duid.len()..len].copy_from_slice(&iaid);
        Some(Self { bytes, len })
    }

    fn key(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The DUID and the IAID of a key.
fn split_key(key: &[u8]) -> (&[u8], [u8; 4]) {
    let (duid, iaid) = key.split_last_chunk().expect("a key ends with an IAID");
    (duid, *iaid)
}

/// The address an IA holds.
struct Binding {
    ip: u128,
    expiry: u64,
    /// Until a Request leases the address, it is only offered.
    leased: bool,
}

/// `None` when there is nothing to restore.
fn read_persist_text(path: &std::path::Path) -> Option<String> {
    match onetdns_core::fs::read_text_limited(path, MAX_PERSIST_FILE) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            onetdns_core::warn!(event = "dhcp6.restore_failed", path = %path.display(), %error, "Could not read saved DHCPv6 leases; starting empty");
            None
        }
    }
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
const OPT_IA_TA: u16 = 4;
const OPT_ORO: u16 = 6;
const OPT_IA_PD: u16 = 25;
pub const OPT_STATUS_CODE: u16 = 13;
pub const OPT_DNS_SERVERS: u16 = 23;

const STATUS_SUCCESS: u16 = 0;
const STATUS_NO_BINDING: u16 = 3;
const STATUS_NO_ADDRS_AVAIL: u16 = 2;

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
    fn option(&self, code: u16) -> Option<&[u8]> {
        let mut matching = self.options.iter().filter(|(c, _)| *c == code);
        let value = matching.next()?.1.as_slice();
        matching.next().is_none().then_some(value)
    }
}

/// A malformed ORO asks for nothing. It only shapes the reply, so the message is still answered.
fn oro_lists(oro: &[u8], code: u16) -> bool {
    oro.len() % 2 == 0
        && oro
            .chunks_exact(2)
            .any(|pair| u16::from_be_bytes([pair[0], pair[1]]) == code)
}

/// All DNR options when the request's ORO asks for them, otherwise none.
fn requested_dnr<'a>(req: &Dhcp6Message, cfg: &'a Dhcp6Config) -> &'a [Vec<u8>] {
    let asked = req
        .options
        .iter()
        .any(|(code, value)| *code == OPT_ORO && oro_lists(value, crate::dnr::OPTION_V6_DNR));
    if asked {
        &cfg.dnr
    } else {
        &[]
    }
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
struct ParsedIaNa<'a> {
    iaid: [u8; 4],
    options: &'a [u8],
}

impl ParsedIaNa<'_> {
    /// Responses assign one address per IA.
    fn first_address(&self) -> Option<u128> {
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
    fn contains_address(&self, expected: u128) -> bool {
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
fn parse_ia_na(ia_na: &[u8]) -> Option<ParsedIaNa<'_>> {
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

fn ia_addr_option(addr: Ipv6Addr, pref: u32, valid: u32) -> Vec<u8> {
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
fn ia_na_option(iaid: [u8; 4], t1: u32, t2: u32, addr: Ipv6Addr, lease: u32) -> (u16, Vec<u8>) {
    let mut d = Vec::new();
    d.extend_from_slice(&iaid);
    d.extend_from_slice(&t1.to_be_bytes());
    d.extend_from_slice(&t2.to_be_bytes());
    d.extend_from_slice(&ia_addr_option(addr, lease, lease));
    (OPT_IA_NA, d)
}

/// RFC 9915 recommended T1 and T2 for the configured lease, without overflow.
fn renewal_timers(lease: u32) -> (u32, u32) {
    if lease == u32::MAX {
        return (u32::MAX, u32::MAX);
    }
    (lease / 2, (u64::from(lease) * 4 / 5) as u32)
}

/// An infinite lease on the wire stays a never-expiring time internally.
fn lease_expiry(now: u64, lease: u32) -> u64 {
    if lease == u32::MAX {
        u64::MAX
    } else {
        now.saturating_add(u64::from(lease))
    }
}

/// Fixed size, without a message string.
fn status_option(code: u16) -> (u16, Vec<u8>) {
    (OPT_STATUS_CODE, code.to_be_bytes().to_vec())
}

/// IA_NA response with a per-IA status instead of an address.
fn ia_na_status_option(iaid: [u8; 4], code: u16) -> (u16, Vec<u8>) {
    let mut data = Vec::with_capacity(18);
    data.extend_from_slice(&iaid);
    data.extend_from_slice(&[0; 8]);
    data.extend_from_slice(&OPT_STATUS_CODE.to_be_bytes());
    data.extend_from_slice(&2u16.to_be_bytes());
    data.extend_from_slice(&code.to_be_bytes());
    (OPT_IA_NA, data)
}

#[derive(Debug, Clone)]
pub struct Dhcp6Config {
    pub server_duid: Vec<u8>,
    pub range_start: Ipv6Addr,
    pub range_end: Ipv6Addr,
    pub dns: Vec<Ipv6Addr>,
    /// OPTION_V6_DNR values, in priority order.
    pub dnr: Vec<Vec<u8>>,
    /// Interface that joins the multicast group; 0 for the OS default.
    pub interface_index: u32,
    pub lease_secs: u32,

    pub lease_file: Option<PathBuf>,
}

pub struct Lease6Info {
    /// Identifies the IA_NA within this client.
    pub duid: Vec<u8>,
    pub iaid: [u8; 4],
    pub ip: Ipv6Addr,
    pub expiry_unix: u64,
}

pub struct Lease6Pool {
    start: Ipv6Addr,
    end: Ipv6Addr,
    lease_secs: u32,
    /// By the key of the IA. At most `MAX_LEASES`, since any client can add to them.
    bindings: HashMap<Box<[u8]>, Binding>,
    /// The addresses of the range that no binding holds.
    free: FreeAddresses,
    /// No binding expires before it.
    next_expiry: u64,
    persist: Option<std::sync::Arc<crate::atomic_file::OrderedFile>>,
    /// Lease changes not yet taken by `take_save`.
    unsaved: bool,
    /// Whether exhaustion was already reported, so each request does not repeat the warning.
    exhausted: bool,
}

impl Lease6Pool {
    pub fn new(cfg: &Dhcp6Config) -> Self {
        let mut pool = Self {
            start: cfg.range_start,
            end: cfg.range_end,
            lease_secs: cfg.lease_secs,
            bindings: cfg
                .lease_file
                .as_deref()
                .map(load_leases6)
                .unwrap_or_default(),
            free: FreeAddresses::new(cfg.range_start.into(), cfg.range_end.into()),
            next_expiry: u64::MAX,
            persist: None,
            unsaved: false,
            exhausted: false,
        };
        pool.reconfigure(cfg);
        pool.unsaved = false;
        pool
    }

    /// Keeps the leases across a service restart; a fresh table would give addresses already out to
    /// other devices. Offers go, and so do leases outside the new range, whose addresses reach
    /// nowhere.
    pub fn reconfigure(&mut self, cfg: &Dhcp6Config) {
        let now = unix_now();
        let mut free = FreeAddresses::new(cfg.range_start.into(), cfg.range_end.into());
        let mut next_expiry = u64::MAX;
        self.bindings.retain(|key, binding| {
            if !binding.leased || binding.expiry <= now {
                return false;
            }
            let fits = free.take(binding.ip);
            if fits {
                next_expiry = next_expiry.min(binding.expiry);
            } else {
                let (duid, iaid) = split_key(key);
                onetdns_core::warn!(event = "dhcp6.stale_lease_dropped", duid = %to_hex(duid), iaid = %to_hex(&iaid), ip = %Ipv6Addr::from(binding.ip), "Removed saved leases outside the current DHCPv6 address range");
            }
            fits
        });
        shrink_if_sparse(&mut self.bindings);
        self.free = free;
        self.next_expiry = next_expiry;
        self.start = cfg.range_start;
        self.end = cfg.range_end;
        self.lease_secs = cfg.lease_secs;
        if self.persist.as_ref().map(|file| file.path()) != cfg.lease_file.as_deref() {
            self.persist = cfg
                .lease_file
                .clone()
                .map(crate::atomic_file::OrderedFile::new);
        }
        self.exhausted = false;
        self.unsaved = true;
    }

    /// Drops expired bindings once the earliest of them expires.
    fn cleanup_expired(&mut self, now: u64) {
        if now < self.next_expiry {
            return;
        }
        let mut next_expiry = u64::MAX;
        self.bindings.retain(|_, binding| {
            let live = binding.expiry > now;
            if live {
                next_expiry = next_expiry.min(binding.expiry);
            } else {
                self.free.give_back(binding.ip);
            }
            live
        });
        self.next_expiry = next_expiry;
        shrink_if_sparse(&mut self.bindings);
    }

    /// Reports only when exhaustion changes; clients keep asking after failures, so reporting per
    /// request would pile up the same warning.
    fn note_availability(&mut self, available: bool) {
        match (available, self.exhausted) {
            (false, false) => {
                onetdns_core::warn!(event = "dhcp6.pool_exhausted", range_start = %self.start, range_end = %self.end, entries = self.bindings.len(), "DHCPv6 address range is full; new devices cannot get an address");
            }
            (true, true) => {
                onetdns_core::info!(event = "dhcp6.pool_available", range_start = %self.start, range_end = %self.end, "DHCPv6 address range has free addresses again");
            }
            _ => {}
        }
        self.exhausted = !available;
    }

    /// The address to advertise to the IA: the one it holds, or a free one kept for it from now
    /// on. `None` at the cap or with no free address.
    fn offer(&mut self, ia: &Ia) -> Option<u128> {
        let now = unix_now();
        self.cleanup_expired(now);
        let expiry = now.saturating_add(OFFER_SECS);
        if let Some(binding) = self.bindings.get_mut(ia.key()) {
            if !binding.leased {
                binding.expiry = expiry;
            }
            return Some(binding.ip);
        }
        let ip = if self.bindings.len() < MAX_LEASES {
            self.free.find()
        } else {
            None
        };
        self.note_availability(ip.is_some());
        let ip = ip?;
        self.free.take(ip);
        self.bindings.insert(
            ia.key().into(),
            Binding {
                ip,
                expiry,
                leased: false,
            },
        );
        self.next_expiry = self.next_expiry.min(expiry);
        Some(ip)
    }

    /// Leases the IA the address it holds, for a full lease from now, if `may` allows it.
    fn lease(&mut self, ia: &Ia, may: impl FnOnce(&Binding) -> bool) -> Option<u128> {
        let now = unix_now();
        self.cleanup_expired(now);
        let binding = self
            .bindings
            .get_mut(ia.key())
            .filter(|binding| may(binding))?;
        binding.leased = true;
        binding.expiry = lease_expiry(now, self.lease_secs);
        self.next_expiry = self.next_expiry.min(binding.expiry);
        self.unsaved = true;
        Some(binding.ip)
    }

    /// Frees the address the IA holds, if `may` allows it.
    fn release(&mut self, ia: &Ia, may: impl FnOnce(&Binding) -> bool) -> bool {
        self.cleanup_expired(unix_now());
        if !self.bindings.get(ia.key()).is_some_and(may) {
            return false;
        }
        if let Some(binding) = self.bindings.remove(ia.key()) {
            self.free.give_back(binding.ip);
        }
        shrink_if_sparse(&mut self.bindings);
        self.unsaved = true;
        true
    }

    /// Live leases by the key of their IA, without offers.
    fn leases(&self) -> impl Iterator<Item = (&[u8], &Binding)> {
        let now = unix_now();
        self.bindings
            .iter()
            .filter(move |(_, binding)| binding.leased && binding.expiry > now)
            .map(|(key, binding)| (&**key, binding))
    }

    pub fn active(&self) -> usize {
        self.leases().count()
    }

    /// For the dashboard.
    pub fn snapshot(&self) -> Vec<Lease6Info> {
        let mut out: Vec<Lease6Info> = self
            .leases()
            .map(|(key, binding)| {
                let (duid, iaid) = split_key(key);
                Lease6Info {
                    duid: duid.to_vec(),
                    iaid,
                    ip: Ipv6Addr::from(binding.ip),
                    expiry_unix: binding.expiry,
                }
            })
            .collect();
        out.sort_by_key(|i| u128::from(i.ip));
        out
    }

    /// The lease file contents when leases changed since the last call. The caller writes it after
    /// releasing the pool lock and before answering the clients those changes are for.
    pub fn take_save(&mut self) -> Option<crate::atomic_file::StagedWrite> {
        if !std::mem::take(&mut self.unsaved) {
            return None;
        }
        let file = self.persist.as_ref()?;
        Some(file.stage(self.lease_file_text()))
    }

    fn lease_file_text(&self) -> String {
        use std::fmt::Write;
        let mut text = String::with_capacity(LEASE_HEADER.len() + self.bindings.len() * 80);
        text.push_str(LEASE_HEADER);
        for (key, binding) in self.leases() {
            let (duid, iaid) = split_key(key);
            push_hex(&mut text, duid);
            text.push(' ');
            push_hex(&mut text, &iaid);
            let _ = writeln!(text, " {} {}", Ipv6Addr::from(binding.ip), binding.expiry);
        }
        text
    }
}

/// Writes pending lease changes without holding the pool lock during the write.
pub fn save_unlocked(pool: &std::sync::Mutex<Lease6Pool>) {
    use onetdns_core::MutexExt;
    let save = pool.lock_recover().take_save();
    if let Some(save) = save {
        if let Err(e) = save.write() {
            onetdns_core::warn!(event = "dhcp6.lease_save_failed", path = ?save.path(), error = %e, "Could not save DHCPv6 leases to file");
        }
    }
}

/// One malformed line discards the whole file: reading half would lose track of which addresses are
/// out and give one address to two clients.
fn load_leases6(path: &std::path::Path) -> HashMap<Box<[u8]>, Binding> {
    let mut out = HashMap::new();
    let mut seen_ips = HashSet::new();
    let Some(text) = read_persist_text(path) else {
        return out;
    };
    let Some(text) = text.strip_prefix(LEASE_HEADER) else {
        onetdns_core::warn!(event = "dhcp6.leases_restore_invalid", path = %path.display(), "DHCPv6 lease file does not match the current format; starting empty");
        return out;
    };
    let now = unix_now();
    let mut malformed = 0u64;
    for line in text.lines() {
        if out.len() >= MAX_LEASES {
            malformed = malformed.saturating_add(1);
            continue;
        }
        let mut toks = line.split_whitespace();
        let (Some(duid_s), Some(iaid_s), Some(ip_s), Some(exp_s)) =
            (toks.next(), toks.next(), toks.next(), toks.next())
        else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let (Some(duid), Some(iaid), Ok(ip), Ok(expiry)) = (
            from_hex(duid_s),
            from_hex_array::<4>(iaid_s),
            ip_s.parse::<Ipv6Addr>(),
            exp_s.parse::<u64>(),
        ) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let Some(ia) = Ia::new(&duid, iaid) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        if toks.next().is_some() {
            malformed = malformed.saturating_add(1);
            continue;
        }
        if expiry <= now {
            continue;
        }
        let ip = u128::from(ip);
        let binding = Binding {
            ip,
            expiry,
            leased: true,
        };
        if !seen_ips.insert(ip) || out.insert(ia.key().into(), binding).is_some() {
            malformed = malformed.saturating_add(1);
        }
    }
    if malformed > 0 {
        onetdns_core::warn!(
            event = "dhcp6.leases_restore_invalid",
            path = %path.display(),
            malformed,
            "DHCPv6 lease file is corrupted; starting empty"
        );
        return HashMap::new();
    }
    out
}

/// How many IAs fit in a response within the standard UDP payload.
fn response_ia_capacity(
    client_id_len: usize,
    cfg: &Dhcp6Config,
    request_type: u8,
    dnr: &[Vec<u8>],
) -> Option<usize> {
    if !valid_duid(&cfg.server_duid) {
        return None;
    }
    let mut fixed = 4usize;
    fixed = fixed.checked_add(4usize.checked_add(client_id_len)?)?;
    fixed = fixed.checked_add(4usize.checked_add(cfg.server_duid.len())?)?;
    if request_type == RELEASE {
        fixed = fixed.checked_add(4 + 2)?;
    } else if !cfg.dns.is_empty() {
        let dns_bytes = cfg.dns.len().checked_mul(16)?;
        if dns_bytes > usize::from(u16::MAX) {
            return None;
        }
        fixed = fixed.checked_add(4usize.checked_add(dns_bytes)?)?;
    }
    for value in dnr {
        fixed = fixed.checked_add(4usize.checked_add(value.len())?)?;
    }
    let remaining = MAX_STANDARD_IPV6_UDP_PAYLOAD.checked_sub(fixed)?;
    Some(remaining / IA_NA_ADDRESS_RESPONSE_WIRE_LEN)
}

/// Validates every IA_NA once and rejects repeated IAIDs within one message.
fn validate_ia_nas(req: &Dhcp6Message, max_count: usize) -> Option<usize> {
    let mut count = 0usize;
    let mut first_iaid = None;
    let mut seen = None::<HashSet<[u8; 4]>>;
    for (code, data) in &req.options {
        if *code != OPT_IA_NA {
            continue;
        }
        let ia = parse_ia_na(data)?;
        count = count.checked_add(1)?;
        if count > max_count {
            return None;
        }
        match (first_iaid, seen.as_mut()) {
            (None, _) => first_iaid = Some(ia.iaid),
            (Some(first), None) => {
                if first == ia.iaid {
                    return None;
                }
                let mut ids = HashSet::with_capacity(8);
                ids.insert(first);
                ids.insert(ia.iaid);
                seen = Some(ids);
            }
            (Some(_), Some(ids)) => {
                if !ids.insert(ia.iaid) {
                    return None;
                }
            }
        }
    }
    (count > 0).then_some(count)
}

/// Requests that commit must carry this server's server ID; otherwise this server would answer
/// requests sent to another server.
pub fn handle(
    req: &Dhcp6Message,
    pool: &mut Lease6Pool,
    cfg: &Dhcp6Config,
) -> Option<Dhcp6Message> {
    if req.msg_type == INFORMATION_REQUEST {
        return information_reply(req, cfg);
    }
    let client_id = req.option(OPT_CLIENT_ID)?;
    match req.msg_type {
        SOLICIT if req.options.iter().any(|(code, _)| *code == OPT_SERVER_ID) => return None,
        SOLICIT => {}
        REQUEST | RENEW | RELEASE if req.option(OPT_SERVER_ID) == Some(&cfg.server_duid) => {}
        REQUEST | RENEW | RELEASE => return None,
        _ => return None,
    }
    let dnr = if req.msg_type == RELEASE {
        &[][..]
    } else {
        requested_dnr(req, cfg)
    };
    let max_ias = response_ia_capacity(client_id.len(), cfg, req.msg_type, dnr)?;
    let ia_count = validate_ia_nas(req, max_ias)?;
    let response_type = if req.msg_type == SOLICIT {
        ADVERTISE
    } else {
        REPLY
    };
    let mut options = Vec::with_capacity(2 + ia_count + usize::from(!cfg.dns.is_empty()));
    options.push((OPT_CLIENT_ID, client_id.to_vec()));
    options.push((OPT_SERVER_ID, cfg.server_duid.clone()));
    let lease = cfg.lease_secs;
    let (t1, t2) = renewal_timers(lease);

    for (_, data) in req.options.iter().filter(|(code, _)| *code == OPT_IA_NA) {
        let ia = parse_ia_na(data)?;
        let holder = Ia::new(client_id, ia.iaid)?;
        let named = |held: &Binding| ia.contains_address(held.ip);
        let answer = match req.msg_type {
            SOLICIT => pool.offer(&holder).ok_or(STATUS_NO_ADDRS_AVAIL),
            // Addresses in a Request are hints, and a client may send none.
            REQUEST => pool
                .lease(&holder, |held| ia.first_address().is_none() || named(held))
                .ok_or(STATUS_NO_ADDRS_AVAIL),
            RENEW => pool
                .lease(&holder, |held| held.leased && named(held))
                .ok_or(STATUS_NO_BINDING),
            RELEASE if pool.release(&holder, |held| held.leased && named(held)) => continue,
            RELEASE => Err(STATUS_NO_BINDING),
            _ => return None,
        };
        options.push(match answer {
            Ok(ip) => ia_na_option(ia.iaid, t1, t2, Ipv6Addr::from(ip), lease),
            Err(status) => ia_na_status_option(ia.iaid, status),
        });
    }
    if req.msg_type == RELEASE {
        options.push(status_option(STATUS_SUCCESS));
    } else if !cfg.dns.is_empty() {
        let dns: Vec<u8> = cfg.dns.iter().flat_map(|d| d.octets()).collect();
        options.push((OPT_DNS_SERVERS, dns));
    }
    for value in dnr {
        options.push((crate::dnr::OPTION_V6_DNR, value.clone()));
    }
    Some(Dhcp6Message {
        msg_type: response_type,
        txid: req.txid,
        options,
    })
}

/// Devices that saw the O flag in a router advertisement ask for DNS servers only this way. Per RFC
/// 8415, requests carrying IA options or naming another server are dropped.
fn information_reply(req: &Dhcp6Message, cfg: &Dhcp6Config) -> Option<Dhcp6Message> {
    if req
        .options
        .iter()
        .any(|(code, _)| matches!(*code, OPT_IA_NA | OPT_IA_TA | OPT_IA_PD))
    {
        return None;
    }
    if req
        .option(OPT_SERVER_ID)
        .is_some_and(|server| server != cfg.server_duid.as_slice())
    {
        return None;
    }
    let mut options = Vec::with_capacity(3);
    if let Some(client_id) = req.option(OPT_CLIENT_ID) {
        if !valid_duid(client_id) {
            return None;
        }
        options.push((OPT_CLIENT_ID, client_id.to_vec()));
    }
    options.push((OPT_SERVER_ID, cfg.server_duid.clone()));
    if !cfg.dns.is_empty() {
        options.push((
            OPT_DNS_SERVERS,
            cfg.dns.iter().flat_map(|d| d.octets()).collect(),
        ));
    }
    for value in requested_dnr(req, cfg) {
        options.push((crate::dnr::OPTION_V6_DNR, value.clone()));
    }
    Some(Dhcp6Message {
        msg_type: REPLY,
        txid: req.txid,
        options,
    })
}

/// Seeded from the hardware address.
pub fn make_server_duid(seed: &[u8; 6]) -> Vec<u8> {
    let mut d = Vec::with_capacity(10);
    d.extend_from_slice(&3u16.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(seed);
    d
}

/// Joins the direct-client group on the chosen link.
fn join_dhcp6_multicast_with<F>(interface_index: u32, mut join: F) -> std::io::Result<()>
where
    F: FnMut(&Ipv6Addr, u32) -> std::io::Result<()>,
{
    join(&DHCP6_CLIENT_MULTICAST, interface_index)
}

/// Replies to direct clients go to UDP 546 whatever the source port.
fn direct_client_destination(mut peer: SocketAddr) -> SocketAddr {
    peer.set_port(546);
    peer
}

pub fn spawn_dhcp6(
    cfg: Dhcp6Config,
    port: u16,
    pool: std::sync::Arc<std::sync::Mutex<Lease6Pool>>,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use onetdns_core::MutexExt;
    use std::sync::atomic::Ordering;
    let sock = onetdns_core::udp::bind((Ipv6Addr::UNSPECIFIED, port))?;
    join_dhcp6_multicast_with(cfg.interface_index, |group, interface| {
        sock.join_multicast_v6(group, interface)
    })?;
    onetdns_core::info!(
        event = "dhcp6.multicast_joined",
        group = %DHCP6_CLIENT_MULTICAST,
        interface = cfg.interface_index,
        "Joined the DHCPv6 client multicast group"
    );
    let wait = onetdns_core::udp::RecvWait::new(Duration::from_millis(500));
    wait.install(&sock)?;
    std::thread::Builder::new()
        .name("dhcp6".into())
        .spawn(move || {
            let mut buf = vec![0u8; DHCP6_RECV_CAPACITY];
            let answer = |packet: &[u8], peer: SocketAddr| -> Option<(SocketAddr, Dhcp6Message)> {
                let n = standard_dhcp6_datagram_len(packet.len())?;
                let req = Dhcp6Message::parse(&packet[..n])?;
                let reply = handle(&req, &mut pool.lock_recover(), &cfg)?;
                let issued = matches!(req.msg_type, REQUEST | RENEW)
                    && reply.options.iter().any(|(code, data)| {
                        *code == OPT_IA_NA
                            && parse_ia_na(data).is_some_and(|ia| ia.first_address().is_some())
                    });
                if issued {
                    onetdns_core::debug!(
                        event = "dhcp6.lease_issued",
                        active = pool.lock_recover().active(),
                        "Issued a DHCPv6 lease"
                    );
                }
                Some((direct_client_destination(peer), reply))
            };
            let mut replies = Vec::new();
            while !shutdown.load(Ordering::Relaxed) {
                match wait.recv_from(&sock, &mut buf) {
                    Ok((n, peer)) => {
                        replies.extend(answer(&buf[..n], peer));
                        // Requests that arrived meanwhile share one lease file write.
                        for _ in 1..crate::dhcp::MAX_REQUEST_BATCH {
                            if !onetdns_core::poll::readable(&sock, Duration::ZERO).unwrap_or(false) {
                                break;
                            }
                            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                                break;
                            };
                            replies.extend(answer(&buf[..n], peer));
                        }
                    }
                    Err(error) => {
                        if !matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) {
                            onetdns_core::warn!(event = "dhcp6.recv_failed", %error, "Failed to receive a DHCPv6 request");
                        }
                    }
                }
                save_unlocked(&pool);
                for (destination, reply) in replies.drain(..) {
                    if let Err(error) = sock.send_to(&reply.encode(), destination) {
                        onetdns_core::warn!(event = "dhcp6.send_failed", peer = %destination, %error, "Failed to send a DHCPv6 reply; the device will not get an address");
                    }
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Request filled to near the maximum datagram with small options the RFC says to ignore.
    fn unknown_option_flood_wire(count: usize) -> Vec<u8> {
        let mut wire = solicit(b"unknown-flood", [0, 0, 0, 1]).encode();
        for _ in 0..count {
            wire.extend_from_slice(&65_000u16.to_be_bytes());
            wire.extend_from_slice(&0u16.to_be_bytes());
        }
        assert!(wire.len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
        wire
    }

    /// Repeats a singleton identifier to fill a standard datagram.
    fn singleton_identifier_flood_wire(code: u16, count: usize) -> Vec<u8> {
        let mut wire = solicit(b"singleton-flood", [0, 0, 0, 1]).encode();
        for _ in 0..count {
            wire.extend_from_slice(&code.to_be_bytes());
            wire.extend_from_slice(&3u16.to_be_bytes());
            wire.extend_from_slice(&[0, 1, 2]);
        }
        assert!(wire.len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
        wire
    }

    fn duid_for(index: usize) -> Vec<u8> {
        (index as u64).to_be_bytes().to_vec()
    }

    fn ia(duid: &[u8], iaid: [u8; 4]) -> Ia {
        Ia::new(duid, iaid).expect("올바른 DUID")
    }

    /// As if the IA had been given the address.
    fn bind(pool: &mut Lease6Pool, ia: &Ia, ip: u128, expiry: u64, leased: bool) {
        assert!(pool.free.take(ip));
        let binding = Binding { ip, expiry, leased };
        assert!(pool.bindings.insert(ia.key().into(), binding).is_none());
        pool.next_expiry = pool.next_expiry.min(expiry);
    }

    fn cfg() -> Dhcp6Config {
        Dhcp6Config {
            server_duid: make_server_duid(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            range_start: "2001:db8::100".parse().unwrap(),
            range_end: "2001:db8::102".parse().unwrap(),
            dns: vec!["2001:db8::1".parse().unwrap()],
            dnr: Vec::new(),
            interface_index: 0,
            lease_secs: 3600,
            lease_file: None,
        }
    }

    fn solicit(duid: &[u8], iaid: [u8; 4]) -> Dhcp6Message {
        let mut ia = Vec::new();
        ia.extend_from_slice(&iaid);
        ia.extend_from_slice(&[0u8; 8]);
        Dhcp6Message {
            msg_type: SOLICIT,
            txid: [1, 2, 3],
            options: vec![(OPT_CLIENT_ID, duid.to_vec()), (OPT_IA_NA, ia)],
        }
    }

    fn ia_status(ia_na: &[u8]) -> Option<u16> {
        let parsed = parse_ia_na(ia_na)?;
        let mut options = parsed.options;
        while !options.is_empty() {
            let code = u16::from_be_bytes([options[0], options[1]]);
            let len = u16::from_be_bytes([options[2], options[3]]) as usize;
            let end = 4 + len;
            if code == OPT_STATUS_CODE && len >= 2 {
                return Some(u16::from_be_bytes([options[4], options[5]]));
            }
            options = &options[end..];
        }
        None
    }

    /// In request order.
    fn assigned_ias(message: &Dhcp6Message) -> Vec<([u8; 4], Ipv6Addr)> {
        message
            .options
            .iter()
            .filter(|(code, _)| *code == OPT_IA_NA)
            .filter_map(|(_, data)| {
                let ia = parse_ia_na(data)?;
                Some((ia.iaid, Ipv6Addr::from(ia.first_address()?)))
            })
            .collect()
    }

    fn ia_lifetimes(message: &Dhcp6Message) -> (u32, u32, u32, u32) {
        let ia = message.option(OPT_IA_NA).expect("IA_NA 응답");
        assert!(ia.len() >= 40);
        (
            u32::from_be_bytes(ia[4..8].try_into().unwrap()),
            u32::from_be_bytes(ia[8..12].try_into().unwrap()),
            u32::from_be_bytes(ia[32..36].try_into().unwrap()),
            u32::from_be_bytes(ia[36..40].try_into().unwrap()),
        )
    }

    #[test]
    fn wire_roundtrip() {
        let m = solicit(b"client-duid", [9, 9, 9, 9]);
        let back = Dhcp6Message::parse(&m.encode()).unwrap();
        assert_eq!(back.msg_type, SOLICIT);
        assert_eq!(back.txid, [1, 2, 3]);
        assert_eq!(back.option(OPT_CLIENT_ID), Some(b"client-duid".as_slice()));
    }

    #[test]
    /// Neither saturates in the T2 computation nor loses the infinity meaning.
    fn large_lease_lifetime_keeps_rfc_renewal_timers() {
        for lease in [u32::MAX - 1, u32::MAX] {
            let mut c = cfg();
            c.lease_secs = lease;
            let reply = handle(
                &solicit(b"large-lifetime", lease.to_be_bytes()),
                &mut Lease6Pool::new(&c),
                &c,
            )
            .unwrap();
            let (t1, t2, preferred, valid) = ia_lifetimes(&reply);
            let expected = if lease == u32::MAX {
                (u32::MAX, u32::MAX)
            } else {
                (lease / 2, (u64::from(lease) * 4 / 5) as u32)
            };

            assert_eq!((t1, t2), expected);
            assert_eq!((preferred, valid), (lease, lease));
            assert!(t1 <= t2 && t2 <= valid);
        }
        assert_eq!(lease_expiry(123, u32::MAX), u64::MAX);
        assert_eq!(
            lease_expiry(123, u32::MAX - 1),
            123 + u64::from(u32::MAX - 1)
        );
    }

    #[test]
    /// Truncation at the receive buffer must not hide a trailing duplicate CLIENT_ID.
    fn receive_capacity_covers_tail_option_validation() {
        let c = cfg();
        let mut request = solicit(b"tail-dup", [0, 0, 0, 1]);
        let prefix_len = request.encode().len();
        let filler_len = 1500usize
            .checked_sub(prefix_len + 4)
            .expect("테스트 prefix가 1500바이트보다 작아야 합니다");
        request.options.push((65_000, vec![0; filler_len]));
        let prefix = request.encode();
        assert_eq!(prefix.len(), 1500);

        let mut full = prefix.clone();
        full.extend_from_slice(&OPT_CLIENT_ID.to_be_bytes());
        full.extend_from_slice(&8u16.to_be_bytes());
        full.extend_from_slice(b"tail-dup");
        assert!(full.len() < MAX_STANDARD_IPV6_UDP_PAYLOAD);

        let truncated = Dhcp6Message::parse(&prefix).unwrap();
        assert!(handle(&truncated, &mut Lease6Pool::new(&c), &c).is_some());
        assert!(Dhcp6Message::parse(&full).is_none());
        let receive_buffer = vec![0u8; DHCP6_RECV_CAPACITY];
        assert!(
            receive_buffer.get(MAX_STANDARD_IPV6_UDP_PAYLOAD).is_some(),
            "작은 recv_from 버퍼는 뒤쪽 중복 식별자를 버리고 앞부분만 실행합니다"
        );
        assert_eq!(
            standard_dhcp6_datagram_len(MAX_STANDARD_IPV6_UDP_PAYLOAD),
            Some(MAX_STANDARD_IPV6_UDP_PAYLOAD)
        );
        assert_eq!(
            standard_dhcp6_datagram_len(MAX_STANDARD_IPV6_UDP_PAYLOAD + 1),
            None
        );
    }

    #[test]
    /// All_DHCP_Relay_Agents_and_Servers on the chosen link.
    fn multicast_join_uses_rfc_group_and_selected_interface() {
        let mut joined = Vec::new();
        join_dhcp6_multicast_with(17, |group, interface| {
            joined.push((*group, interface));
            Ok(())
        })
        .unwrap();

        assert_eq!(joined, vec![("ff02::1:2".parse::<Ipv6Addr>().unwrap(), 17)]);
    }

    #[test]
    /// Answers a direct client on any source port at 546, keeping the scope.
    fn direct_client_reply_uses_port_546_and_preserves_scope() {
        let peer = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1234".parse().unwrap(),
            62_000,
            77,
            17,
        ));

        let destination = direct_client_destination(peer);

        let std::net::SocketAddr::V6(destination) = destination else {
            panic!("DHCPv6 client destination must stay IPv6");
        };
        assert_eq!(destination.ip(), &"fe80::1234".parse::<Ipv6Addr>().unwrap());
        assert_eq!(destination.port(), 546);
        assert_eq!(destination.flowinfo(), 77);
        assert_eq!(destination.scope_id(), 17);
    }

    #[test]
    /// Ignored options are not amplified into owned Vecs and option metadata.
    fn unknown_option_flood_is_ignored_without_storage_amplification() {
        let c = cfg();
        let wire = unknown_option_flood_wire(16_000);
        let parsed = Dhcp6Message::parse(&wire).unwrap();

        assert_eq!(parsed.options.len(), 2);
        assert!(parsed.options.capacity() <= 4);
        assert!(handle(&parsed, &mut Lease6Pool::new(&c), &c).is_some());
    }

    #[test]
    /// The parser stops before owning thousands of Vecs.
    fn duplicate_singleton_flood_is_rejected_during_parse() {
        assert!(
            Dhcp6Message::parse(&singleton_identifier_flood_wire(OPT_CLIENT_ID, 8_000)).is_none()
        );
        assert!(
            Dhcp6Message::parse(&singleton_identifier_flood_wire(OPT_SERVER_ID, 8_000)).is_none()
        );
    }

    #[test]
    /// Enforced on the wire: 2-byte type and 1 to 128 identifier bytes.
    fn duid_wire_length_is_bounded_before_state_changes() {
        assert!(Dhcp6Message::parse(&solicit(&[0; 2], [0; 4]).encode()).is_none());
        assert!(Dhcp6Message::parse(&solicit(&[0; 3], [0; 4]).encode()).is_some());
        assert!(Dhcp6Message::parse(&solicit(&[0; MAX_DUID_LEN], [0; 4]).encode()).is_some());
        assert!(Dhcp6Message::parse(&solicit(&[0; MAX_DUID_LEN + 1], [0; 4]).encode()).is_none());
    }

    #[test]
    /// IA counts no response could carry are rejected in the parser, at bounded cost.
    fn impossible_ia_count_is_rejected_during_parse() {
        let absolute_response_capacity =
            (MAX_STANDARD_IPV6_UDP_PAYLOAD - 4) / IA_NA_ADDRESS_RESPONSE_WIRE_LEN;
        let mut wire = vec![SOLICIT, 1, 2, 3];
        for iaid in 0..=absolute_response_capacity as u32 {
            wire.extend_from_slice(&OPT_IA_NA.to_be_bytes());
            wire.extend_from_slice(&12u16.to_be_bytes());
            wire.extend_from_slice(&iaid.to_be_bytes());
            wire.extend_from_slice(&[0; 8]);
        }
        assert!(wire.len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);

        assert!(Dhcp6Message::parse(&wire).is_none());
    }

    #[test]
    #[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp6_unknown_option_flood_parse -- --ignored --nocapture"]
    fn bench_dhcp6_unknown_option_flood_parse() {
        const OPS: usize = 64;
        const ROUNDS: usize = 6;
        let wire = unknown_option_flood_wire(16_000);

        for round in 0..ROUNDS {
            let started = std::time::Instant::now();
            for _ in 0..OPS {
                let parsed = Dhcp6Message::parse(std::hint::black_box(&wire)).unwrap();
                std::hint::black_box(parsed);
            }
            let ns_per_parse = started.elapsed().as_nanos() / OPS as u128;
            println!(
                "dhcp6_unknown_flood round={} ns_per_parse={ns_per_parse}",
                round + 1
            );
        }
    }

    #[test]
    /// The worst-case multi-IA response is checked against the UDP limit before any state changes.
    fn multi_ia_response_budget_is_checked_before_state_changes() {
        let mut c = cfg();
        c.range_end = "2001:db8::ffff".parse().unwrap();
        let duid = b"response-budget";
        let capacity = response_ia_capacity(duid.len(), &c, SOLICIT, &[]).unwrap();
        let request_with = |count: usize| {
            let mut request = solicit(duid, 0u32.to_be_bytes());
            for iaid in 1..count as u32 {
                let mut ia = Vec::from(iaid.to_be_bytes());
                ia.extend_from_slice(&[0; 8]);
                request.options.push((OPT_IA_NA, ia));
            }
            request
        };

        let mut fitting_pool = Lease6Pool::new(&c);
        let fitting = handle(&request_with(capacity), &mut fitting_pool, &c).unwrap();
        assert!(fitting.encode().len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
        assert_eq!(fitting_pool.bindings.len(), capacity);

        let mut oversized_pool = Lease6Pool::new(&c);
        assert!(handle(&request_with(capacity + 1), &mut oversized_pool, &c).is_none());
        assert_eq!(oversized_pool.bindings.len(), 0);

        // Requested DNR options count against the same budget.
        c.dnr = vec![vec![0; 4_000]];
        let with_dnr = response_ia_capacity(duid.len(), &c, SOLICIT, &c.dnr).unwrap();
        assert!(with_dnr < capacity);
        let asking = |count: usize| {
            let mut request = request_with(count);
            request.options.push((OPT_ORO, vec![0, 144]));
            request
        };
        let mut pool = Lease6Pool::new(&c);
        let fitting = handle(&asking(with_dnr), &mut pool, &c).unwrap();
        assert!(fitting.encode().len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
        let mut pool = Lease6Pool::new(&c);
        assert!(handle(&asking(with_dnr + 1), &mut pool, &c).is_none());
        assert!(pool.bindings.is_empty());
    }

    #[test]
    fn dnr_options_go_out_only_when_the_oro_asks() {
        let mut c = cfg();
        c.dnr = vec![vec![0, 1, 0xaa], vec![0, 3, 0xbb]];
        let dnr_values = |reply: &Dhcp6Message| -> Vec<Vec<u8>> {
            reply
                .options
                .iter()
                .filter(|(code, _)| *code == 144)
                .map(|(_, value)| value.clone())
                .collect()
        };
        let duid = b"dnr-client";

        let mut pool = Lease6Pool::new(&c);
        let plain = handle(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
        assert!(dnr_values(&plain).is_empty());

        let mut asking = solicit(duid, [0, 0, 0, 2]);
        asking.options.push((OPT_ORO, vec![0, 23, 0, 144]));
        let advertise = handle(&asking, &mut pool, &c).unwrap();
        assert_eq!(dnr_values(&advertise), c.dnr);
        let wire = advertise.encode();
        let first = wire
            .windows(4)
            .position(|w| w == [0, 144, 0, 3])
            .expect("OPTION_V6_DNR");
        assert_eq!(
            &wire[first..first + 14],
            b"\x00\x90\x00\x03\x00\x01\xaa\x00\x90\x00\x03\x00\x03\xbb"
        );

        let information = Dhcp6Message {
            msg_type: INFORMATION_REQUEST,
            txid: [4, 5, 6],
            options: vec![(OPT_ORO, vec![0, 144])],
        };
        let reply = handle(&information, &mut pool, &c).unwrap();
        assert_eq!(dnr_values(&reply), c.dnr);

        c.dnr.clear();
        assert!(dnr_values(&handle(&asking, &mut pool, &c).unwrap()).is_empty());
    }

    #[test]
    /// An ORO is kept only as whether it asks for DNR, so repeating it allocates nothing more, and
    /// a malformed one is ignored rather than refused.
    fn oro_is_reduced_to_the_dnr_request() {
        let mut wire = solicit(b"oro-flood", [0, 0, 0, 1]).encode();
        for _ in 0..1_000 {
            wire.extend_from_slice(&[0, 6, 0, 4, 0, 23, 0, 144]);
        }
        let parsed = Dhcp6Message::parse(&wire).unwrap();
        assert_eq!(parsed.options.len(), 3);
        assert_eq!(parsed.option(OPT_ORO), Some(&[0, 144][..]));

        let mut odd = solicit(b"oro-odd", [0, 0, 0, 1]).encode();
        odd.extend_from_slice(&[0, 6, 0, 3, 0, 144, 0]);
        let parsed = Dhcp6Message::parse(&odd).expect("잘못된 ORO가 있어도 메시지는 받음");
        assert!(parsed.option(OPT_ORO).is_none());
    }

    #[test]
    #[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp6_many_ia_validation -- --ignored --nocapture"]
    /// Whether validation cost grows with the square of the IA count.
    fn bench_dhcp6_many_ia_validation() {
        const IA_COUNT: usize = 1_024;
        const OPS: usize = 64;
        let mut request = solicit(b"many-ia", 0u32.to_be_bytes());
        for iaid in 1..IA_COUNT as u32 {
            let mut ia = Vec::from(iaid.to_be_bytes());
            ia.extend_from_slice(&[0; 8]);
            request.options.push((OPT_IA_NA, ia));
        }

        let started = std::time::Instant::now();
        for _ in 0..OPS {
            assert_eq!(
                std::hint::black_box(validate_ia_nas(std::hint::black_box(&request), usize::MAX,)),
                Some(IA_COUNT)
            );
        }
        println!(
            "dhcp6_many_ia count={IA_COUNT} ns_per_validation={}",
            started.elapsed().as_nanos() / OPS as u128
        );
    }

    #[test]
    /// Accepting the front part would let a truncated request through.
    fn malformed_option_is_rejected_instead_of_partially_applied() {
        let encoded = solicit(b"client-duid", [9, 9, 9, 9]).encode();

        let mut truncated = encoded.clone();
        truncated.pop();
        assert!(Dhcp6Message::parse(&truncated).is_none());

        let mut trailing = encoded;
        trailing.push(0xff);
        assert!(Dhcp6Message::parse(&trailing).is_none());
    }

    #[test]
    fn solicit_advertises_request_replies() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);

        let adv = handle(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
        assert_eq!(adv.msg_type, ADVERTISE);
        assert_eq!(adv.option(OPT_CLIENT_ID), Some(b"duid-a".as_slice()));
        assert_eq!(adv.option(OPT_SERVER_ID), Some(c.server_duid.as_slice()));

        let ia = adv.option(OPT_IA_NA).unwrap();
        let addr_bytes = &ia[16..32];
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(addr_bytes).unwrap());
        assert_eq!(address, "2001:db8::100".parse::<Ipv6Addr>().unwrap());

        let mut req = solicit(b"duid-a", [1, 0, 0, 1]);
        req.msg_type = REQUEST;
        req.options.retain(|(code, _)| *code != OPT_IA_NA);
        req.options
            .push(ia_na_option([1, 0, 0, 1], 0, 0, address, 3_600));
        req.options.push((OPT_SERVER_ID, c.server_duid.clone()));
        let reply = handle(&req, &mut pool, &c).unwrap();
        assert_eq!(reply.msg_type, REPLY);
        assert_eq!(pool.active(), 1);

        let mut changed = c.clone();
        changed.dns = vec!["2001:db8::53".parse().unwrap()];
        pool.reconfigure(&changed);
        assert_eq!(pool.active(), 1);
        let other = handle(&solicit(b"duid-b", [2, 0, 0, 2]), &mut pool, &changed).unwrap();
        let other_ia = other.option(OPT_IA_NA).unwrap();
        assert_ne!(
            Ipv6Addr::from(<[u8; 16]>::try_from(&other_ia[16..32]).unwrap()),
            address
        );
    }

    #[test]
    fn only_a_reply_that_binds_leaves_a_lease_file_write() {
        let path =
            std::env::temp_dir().join(format!("onetdns-lease6-take-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut c = cfg();
        c.lease_file = Some(path.clone());
        let mut pool = Lease6Pool::new(&c);

        let adv = handle(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
        assert!(
            pool.take_save().is_none(),
            "광고만으로는 임대 파일을 쓰지 않습니다"
        );
        let ia = adv.option(OPT_IA_NA).unwrap();
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(&ia[16..32]).unwrap());
        let mut req = solicit(b"duid-a", [1, 0, 0, 1]);
        req.msg_type = REQUEST;
        req.options.retain(|(code, _)| *code != OPT_IA_NA);
        req.options
            .push(ia_na_option([1, 0, 0, 1], 0, 0, address, 3_600));
        req.options.push((OPT_SERVER_ID, c.server_duid.clone()));
        assert_eq!(handle(&req, &mut pool, &c).unwrap().msg_type, REPLY);
        pool.take_save()
            .expect("주소를 묶은 응답 앞에는 임대 파일 쓰기가 있어야 합니다")
            .write()
            .unwrap();
        assert!(pool.take_save().is_none());
        assert_eq!(Lease6Pool::new(&c).active(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    /// Devices that saw the O flag in a router advertisement ask for DNS servers only this way.
    /// Requests carrying IA options or naming another server are dropped per RFC 8415.
    fn information_request_gets_dns_servers() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let mut info = Dhcp6Message {
            msg_type: INFORMATION_REQUEST,
            txid: [7, 7, 7],
            options: vec![(OPT_CLIENT_ID, b"stateless".to_vec())],
        };
        let reply = handle(&info, &mut pool, &c).unwrap();
        assert_eq!(reply.msg_type, REPLY);
        assert_eq!(reply.txid, [7, 7, 7]);
        assert_eq!(reply.option(OPT_SERVER_ID), Some(c.server_duid.as_slice()));
        assert_eq!(reply.option(OPT_CLIENT_ID), Some(b"stateless".as_slice()));
        assert_eq!(
            reply.option(OPT_DNS_SERVERS),
            Some(
                "2001:db8::1"
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .as_slice()
            )
        );
        assert_eq!(pool.active(), 0);

        let anonymous = Dhcp6Message {
            msg_type: INFORMATION_REQUEST,
            txid: [8, 8, 8],
            options: Vec::new(),
        };
        assert!(handle(&anonymous, &mut pool, &c).is_some());

        info.options.push((OPT_SERVER_ID, b"someone-else".to_vec()));
        assert!(handle(&info, &mut pool, &c).is_none());
        info.options.pop();
        info.options.push((OPT_IA_NA, vec![0; 12]));
        assert!(handle(&info, &mut pool, &c).is_none());
    }

    #[test]
    fn request_commits_the_address_advertised_to_each_duid() {
        let mut c = cfg();
        c.range_end = c.range_start;
        let mut pool = Lease6Pool::new(&c);

        let advertised = handle(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
        let address = Ipv6Addr::from(
            <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
        );

        let exhausted = handle(&solicit(b"duid-b", [2, 0, 0, 2]), &mut pool, &c).unwrap();
        assert_eq!(
            ia_status(exhausted.option(OPT_IA_NA).unwrap()),
            Some(STATUS_NO_ADDRS_AVAIL),
            "점유된 주소를 중복 광고하지 말고 명시적으로 고갈을 알려야 합니다"
        );

        let mut request = solicit(b"duid-a", [1, 0, 0, 1]);
        request.msg_type = REQUEST;
        request.options.retain(|(code, _)| *code != OPT_IA_NA);
        request
            .options
            .push(ia_na_option([1, 0, 0, 1], 0, 0, address, 3_600));
        request.options.push((OPT_SERVER_ID, c.server_duid.clone()));
        let reply = handle(&request, &mut pool, &c).unwrap();
        let committed = Ipv6Addr::from(
            <[u8; 16]>::try_from(&reply.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
        );

        assert_eq!(committed, address);
        assert_eq!(pool.snapshot()[0].ip, address);
    }

    #[test]
    /// A mismatched IAADDR changes no state.
    fn request_and_release_require_the_owned_ia_address() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let duid = b"duid-owned";
        let advertised = handle(&solicit(duid, [7, 0, 0, 1]), &mut pool, &c).unwrap();
        let address = Ipv6Addr::from(
            <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
        );
        let wrong = Ipv6Addr::from(u128::from(address) + 1);

        let mut bad_request = solicit(duid, [7, 0, 0, 1]);
        bad_request.msg_type = REQUEST;
        bad_request.options.retain(|(code, _)| *code != OPT_IA_NA);
        bad_request
            .options
            .push(ia_na_option([7, 0, 0, 1], 0, 0, wrong, 3_600));
        bad_request
            .options
            .push((OPT_SERVER_ID, c.server_duid.clone()));
        let bad_request_reply = handle(&bad_request, &mut pool, &c).unwrap();
        assert_eq!(
            ia_status(bad_request_reply.option(OPT_IA_NA).unwrap()),
            Some(STATUS_NO_ADDRS_AVAIL)
        );
        assert_eq!(pool.active(), 0);

        let mut good_request = bad_request;
        good_request.options.retain(|(code, _)| *code != OPT_IA_NA);
        good_request
            .options
            .push(ia_na_option([7, 0, 0, 1], 0, 0, address, 3_600));
        assert!(handle(&good_request, &mut pool, &c).is_some());
        assert_eq!(pool.active(), 1);

        let mut bad_renew = good_request.clone();
        bad_renew.msg_type = RENEW;
        bad_renew.options.retain(|(code, _)| *code != OPT_IA_NA);
        bad_renew
            .options
            .push(ia_na_option([7, 0, 0, 1], 0, 0, wrong, 3_600));
        let bad_renew_reply = handle(&bad_renew, &mut pool, &c).unwrap();
        assert_eq!(
            ia_status(bad_renew_reply.option(OPT_IA_NA).unwrap()),
            Some(STATUS_NO_BINDING)
        );
        assert_eq!(pool.active(), 1);

        let mut good_renew = bad_renew;
        good_renew.options.retain(|(code, _)| *code != OPT_IA_NA);
        good_renew
            .options
            .push(ia_na_option([7, 0, 0, 1], 0, 0, address, 3_600));
        assert!(handle(&good_renew, &mut pool, &c).is_some());
        assert_eq!(pool.active(), 1);

        let mut bad_release = good_renew;
        bad_release.msg_type = RELEASE;
        bad_release.options.retain(|(code, _)| *code != OPT_IA_NA);
        bad_release
            .options
            .push(ia_na_option([7, 0, 0, 1], 0, 0, wrong, 0));
        let bad_release_reply = handle(&bad_release, &mut pool, &c).unwrap();
        assert_eq!(
            ia_status(bad_release_reply.option(OPT_IA_NA).unwrap()),
            Some(STATUS_NO_BINDING)
        );
        assert_eq!(pool.active(), 1);

        bad_release.options.retain(|(code, _)| *code != OPT_IA_NA);
        bad_release
            .options
            .push(ia_na_option([7, 0, 0, 1], 0, 0, address, 0));
        let released = handle(&bad_release, &mut pool, &c).unwrap();
        assert_eq!(released.msg_type, REPLY);
        assert_eq!(
            released.option(OPT_STATUS_CODE),
            Some(STATUS_SUCCESS.to_be_bytes().as_slice())
        );
        assert_eq!(pool.active(), 0);
    }

    #[test]
    fn an_address_that_is_only_offered_cannot_be_renewed_or_released() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let advertised = handle(&solicit(b"duid-offered", [7, 0, 0, 1]), &mut pool, &c).unwrap();
        let [(iaid, address)] = assigned_ias(&advertised)[..] else {
            panic!("IA 하나를 광고해야 합니다");
        };
        let mut request = solicit(b"duid-offered", iaid);
        request.options = vec![
            (OPT_CLIENT_ID, b"duid-offered".to_vec()),
            ia_na_option(iaid, 0, 0, address, 0),
            (OPT_SERVER_ID, c.server_duid.clone()),
        ];
        for kind in [RENEW, RELEASE] {
            request.msg_type = kind;
            let reply = handle(&request, &mut pool, &c).unwrap();
            assert_eq!(
                ia_status(reply.option(OPT_IA_NA).unwrap()),
                Some(STATUS_NO_BINDING)
            );
            assert_eq!(pool.active(), 0);
        }
        request.msg_type = REQUEST;
        let reply = handle(&request, &mut pool, &c).unwrap();
        assert_eq!(assigned_ias(&reply), [(iaid, address)]);
        assert_eq!(pool.active(), 1);
    }

    #[test]
    /// Missing, truncated, or repeated IA_NA is refused.
    fn address_messages_require_one_well_formed_ia_na() {
        let c = cfg();
        let mut truncated_nested = vec![0; 12];
        truncated_nested.extend_from_slice(&OPT_IA_ADDR.to_be_bytes());
        truncated_nested.extend_from_slice(&24u16.to_be_bytes());
        truncated_nested.extend_from_slice(&[0; 8]);
        let (_, mut multiple_address_hints) =
            ia_na_option([0, 0, 0, 1], 0, 0, "2001:db8::100".parse().unwrap(), 3_600);
        multiple_address_hints.extend_from_slice(&ia_addr_option(
            "2001:db8::101".parse().unwrap(),
            3_600,
            3_600,
        ));
        let (_, mut truncated_address_suboption) =
            ia_na_option([0, 0, 0, 1], 0, 0, "2001:db8::100".parse().unwrap(), 3_600);
        truncated_address_suboption[14..16].copy_from_slice(&26u16.to_be_bytes());
        truncated_address_suboption.extend_from_slice(&[0, 1]);
        for options in [
            vec![(OPT_CLIENT_ID, b"missing".to_vec())],
            vec![
                (OPT_CLIENT_ID, b"short".to_vec()),
                (OPT_IA_NA, vec![0, 0, 0, 1]),
            ],
            vec![
                (OPT_CLIENT_ID, b"duplicate".to_vec()),
                (OPT_IA_NA, vec![0; 12]),
                (OPT_IA_NA, vec![0; 12]),
            ],
            vec![
                (OPT_CLIENT_ID, b"truncated-nested".to_vec()),
                (OPT_IA_NA, truncated_nested),
            ],
            vec![
                (OPT_CLIENT_ID, b"truncated-address-child".to_vec()),
                (OPT_IA_NA, truncated_address_suboption),
            ],
            vec![
                (OPT_CLIENT_ID, b"duplicate-client".to_vec()),
                (OPT_CLIENT_ID, b"duplicate-client".to_vec()),
                (OPT_IA_NA, vec![0; 12]),
            ],
        ] {
            let request = Dhcp6Message {
                msg_type: SOLICIT,
                txid: [1, 2, 3],
                options,
            };
            assert!(handle(&request, &mut Lease6Pool::new(&c), &c).is_none());
        }

        let multiple_hints = Dhcp6Message {
            msg_type: SOLICIT,
            txid: [1, 2, 3],
            options: vec![
                (OPT_CLIENT_ID, b"multiple-address-hints".to_vec()),
                (OPT_IA_NA, multiple_address_hints),
            ],
        };
        assert!(handle(&multiple_hints, &mut Lease6Pool::new(&c), &c).is_some());
    }

    #[test]
    /// A repeated SERVER_ID cannot commit a valid offer.
    fn request_requires_one_server_id() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let duid = b"duplicate-server";
        let advertised = handle(&solicit(duid, [4, 0, 0, 1]), &mut pool, &c).unwrap();
        let address = Ipv6Addr::from(
            <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
        );
        let mut request = Dhcp6Message {
            msg_type: REQUEST,
            txid: [1, 2, 3],
            options: vec![
                (OPT_CLIENT_ID, duid.to_vec()),
                ia_na_option([4, 0, 0, 1], 0, 0, address, 3_600),
                (OPT_SERVER_ID, c.server_duid.clone()),
                (OPT_SERVER_ID, c.server_duid.clone()),
            ],
        };

        assert!(handle(&request, &mut pool, &c).is_none());
        assert_eq!(pool.active(), 0);
        request.options.pop();
        assert!(handle(&request, &mut pool, &c).is_some());
        assert_eq!(pool.active(), 1);
    }

    #[test]
    fn same_duid_can_hold_distinct_iaids() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let duid = b"multi-interface-client";

        let first = handle(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
        let second = handle(&solicit(duid, [0, 0, 0, 2]), &mut pool, &c).unwrap();
        let first_address = &first.option(OPT_IA_NA).unwrap()[16..32];
        let second_address = &second.option(OPT_IA_NA).unwrap()[16..32];

        assert_ne!(
            first_address, second_address,
            "DUID만 키로 쓰면 서로 다른 인터페이스의 IA가 같은 offer로 합쳐집니다"
        );
    }

    #[test]
    fn the_ias_of_a_client_end_independently() {
        let mut c = cfg();
        c.range_end = "2001:db8::110".parse().unwrap();
        let mut pool = Lease6Pool::new(&c);
        let ia = |id: u8| ia(b"four-ia-client", [0, 0, 0, id]);
        let first = u128::from(c.range_start);
        let now = unix_now();
        for id in 1..=4 {
            let expiry = if id == 3 { now } else { now + 3_600 };
            bind(&mut pool, &ia(id), first + u128::from(id), expiry, true);
        }

        assert!(pool.release(&ia(2), |_| true));
        assert!(pool.release(&ia(1), |_| true));
        assert!(!pool.release(&ia(3), |_| true), "만료된 임대");
        assert_eq!(pool.active(), 1);
        assert_eq!(pool.snapshot()[0].iaid, [0, 0, 0, 4]);
        for id in 1..=3 {
            assert!(pool.free.take(first + id), "돌려받은 주소는 비어 있다");
        }
        assert!(!pool.free.take(first + 4));
    }

    #[test]
    /// Knowing the advertised address is not enough to commit the offer under another IAID.
    fn request_cannot_switch_the_offered_iaid() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let duid = b"iaid-switch";
        let advertised = handle(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
        let address = Ipv6Addr::from(
            <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
        );
        let request = Dhcp6Message {
            msg_type: REQUEST,
            txid: [1, 2, 3],
            options: vec![
                (OPT_CLIENT_ID, duid.to_vec()),
                ia_na_option([0, 0, 0, 2], 0, 0, address, 0),
                (OPT_SERVER_ID, c.server_duid.clone()),
            ],
        };

        let reply = handle(&request, &mut pool, &c).unwrap();
        assert_eq!(
            ia_status(reply.option(OPT_IA_NA).unwrap()),
            Some(STATUS_NO_ADDRS_AVAIL)
        );
        assert_eq!(pool.active(), 0);
    }

    #[test]
    /// busybox udhcpc6 sends its Request with the IAID alone.
    fn a_request_without_an_address_hint_commits_the_offer() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let duid = b"no-hint";
        let advertised = handle(&solicit(duid, [0, 0, 0, 3]), &mut pool, &c).unwrap();
        let address = Ipv6Addr::from(
            <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
        );
        let request = Dhcp6Message {
            msg_type: REQUEST,
            txid: [1, 2, 3],
            options: vec![
                (OPT_CLIENT_ID, duid.to_vec()),
                (OPT_IA_NA, vec![0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0]),
                (OPT_SERVER_ID, c.server_duid.clone()),
            ],
        };

        let reply = handle(&request, &mut pool, &c).unwrap();
        let committed = Ipv6Addr::from(
            <[u8; 16]>::try_from(&reply.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
        );
        assert_eq!(committed, address);
        assert_eq!(pool.active(), 1);
    }

    #[test]
    fn solicit_handles_multiple_identity_associations() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let mut request = solicit(b"multi-ia", [0, 0, 0, 1]);
        request.options.push((OPT_IA_NA, {
            let mut ia = Vec::from([0, 0, 0, 2]);
            ia.extend_from_slice(&[0; 8]);
            ia
        }));

        let advertised = handle(&request, &mut pool, &c).unwrap();
        let ias: Vec<&[u8]> = advertised
            .options
            .iter()
            .filter(|(code, _)| *code == OPT_IA_NA)
            .map(|(_, data)| data.as_slice())
            .collect();
        assert_eq!(ias.len(), 2);
        assert_eq!(&ias[0][..4], &[0, 0, 0, 1]);
        assert_eq!(&ias[1][..4], &[0, 0, 0, 2]);
        assert_ne!(&ias[0][16..32], &ias[1][16..32]);
    }

    #[test]
    /// Releasing one IA leaves the others.
    fn multiple_identity_associations_have_independent_lifecycles() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let duid = b"multi-ia-lifecycle";
        let mut solicit_message = solicit(duid, [0, 0, 0, 1]);
        solicit_message.options.push((OPT_IA_NA, {
            let mut ia = Vec::from([0, 0, 0, 2]);
            ia.extend_from_slice(&[0; 8]);
            ia
        }));
        let advertised = handle(&solicit_message, &mut pool, &c).unwrap();
        let assigned = assigned_ias(&advertised);
        assert_eq!(assigned.len(), 2);

        let address_options = || {
            assigned
                .iter()
                .map(|(iaid, address)| ia_na_option(*iaid, 0, 0, *address, 0))
                .collect::<Vec<_>>()
        };
        let mut request_options = vec![(OPT_CLIENT_ID, duid.to_vec())];
        request_options.extend(address_options());
        request_options.push((OPT_SERVER_ID, c.server_duid.clone()));
        let request = Dhcp6Message {
            msg_type: REQUEST,
            txid: [4, 5, 6],
            options: request_options,
        };
        let reply = handle(&request, &mut pool, &c).unwrap();
        assert_eq!(assigned_ias(&reply), assigned);
        assert_eq!(pool.active(), 2);

        let mut renew = request.clone();
        renew.msg_type = RENEW;
        assert_eq!(
            assigned_ias(&handle(&renew, &mut pool, &c).unwrap()),
            assigned
        );
        assert_eq!(pool.active(), 2);

        let release = Dhcp6Message {
            msg_type: RELEASE,
            txid: [7, 8, 9],
            options: vec![
                (OPT_CLIENT_ID, duid.to_vec()),
                ia_na_option(assigned[0].0, 0, 0, assigned[0].1, 0),
                (OPT_SERVER_ID, c.server_duid.clone()),
            ],
        };
        let released = handle(&release, &mut pool, &c).unwrap();
        assert_eq!(
            released.option(OPT_STATUS_CODE),
            Some(STATUS_SUCCESS.to_be_bytes().as_slice())
        );
        assert_eq!(pool.active(), 1);
        assert_eq!(pool.snapshot()[0].iaid, assigned[1].0);
        assert_eq!(pool.snapshot()[0].ip, assigned[1].1);
    }

    #[test]
    /// Per RFC 9915.
    fn solicit_with_server_id_is_discarded() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let mut request = solicit(b"server-id-in-solicit", [0, 0, 0, 1]);
        request.options.push((OPT_SERVER_ID, c.server_duid.clone()));

        assert!(handle(&request, &mut pool, &c).is_none());
        assert!(pool.bindings.is_empty());
    }

    #[test]
    /// Leases and offers share one cap, and expired offers free their addresses.
    fn dhcp6_offers_share_the_state_cap_and_expire() {
        let mut c = cfg();
        c.range_start = "2001:db8::10".parse().unwrap();
        c.range_end = "2001:db8::ffff:ffff".parse().unwrap();
        let mut pool = Lease6Pool::new(&c);
        let first = u128::from(c.range_start);
        for index in 0..MAX_LEASES {
            bind(
                &mut pool,
                &ia(&duid_for(index), [0; 4]),
                first + u128::try_from(index).unwrap(),
                u64::MAX,
                index % 2 == 0,
            );
        }
        assert!(pool.offer(&ia(&duid_for(MAX_LEASES), [0; 4])).is_none());
        assert!(pool.offer(&ia(&duid_for(0), [0; 4])).is_some());

        let mut small = cfg();
        small.range_end = small.range_start;
        let mut small_pool = Lease6Pool::new(&small);
        let ip = u128::from(small.range_start);
        bind(
            &mut small_pool,
            &ia(b"first", [0; 4]),
            ip,
            unix_now(),
            false,
        );
        assert_eq!(small_pool.offer(&ia(b"second", [0; 4])), Some(ip));
        assert_eq!(small_pool.bindings.len(), 1);
    }

    #[test]
    fn pool_distinct_and_exhaustion() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let first = u128::from(c.range_start);
        for (duid, ip) in [b"aaa", b"bbb", b"ccc"].into_iter().zip(first..) {
            let ia = ia(duid, [0; 4]);
            assert_eq!(pool.offer(&ia), Some(ip));
            assert_eq!(pool.lease(&ia, |_| true), Some(ip));
        }
        assert_eq!(pool.offer(&ia(b"ddd", [0; 4])), None);
        assert_eq!(pool.offer(&ia(b"aaa", [0; 4])), Some(first));
    }

    #[test]
    fn soliciting_again_extends_an_offer_but_not_a_lease() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let ia = ia(b"client", [0; 4]);
        let ip = pool.offer(&ia);
        let expiry = |pool: &Lease6Pool| pool.bindings[ia.key()].expiry;

        let soon = unix_now() + 1;
        pool.bindings.get_mut(ia.key()).unwrap().expiry = soon;
        assert_eq!(pool.offer(&ia), ip);
        assert!(expiry(&pool) > soon);

        pool.lease(&ia, |_| true);
        let leased_until = expiry(&pool);
        assert_eq!(pool.offer(&ia), ip);
        assert_eq!(expiry(&pool), leased_until);
    }

    #[test]
    fn bindings_end_when_they_expire() {
        let mut c = cfg();
        c.lease_secs = 5;
        assert!(u64::from(c.lease_secs) < OFFER_SECS);
        let mut pool = Lease6Pool::new(&c);
        let ia = ia(b"client", [0; 4]);

        pool.offer(&ia);
        pool.cleanup_expired(unix_now() + OFFER_SECS);
        assert!(pool.bindings.is_empty());

        pool.offer(&ia);
        pool.lease(&ia, |_| true);
        pool.cleanup_expired(unix_now() + u64::from(c.lease_secs));
        assert!(pool.bindings.is_empty());
    }

    #[test]
    fn a_narrower_range_drops_the_leases_outside_it() {
        let mut c = cfg();
        let mut pool = Lease6Pool::new(&c);
        let first = u128::from(c.range_start);
        let expiry = unix_now() + 3_600;
        bind(&mut pool, &ia(b"inside", [0; 4]), first + 1, expiry, true);
        bind(&mut pool, &ia(b"outside", [0; 4]), first, expiry, true);
        bind(&mut pool, &ia(b"offer", [0; 4]), first + 2, expiry, false);

        c.range_start = Ipv6Addr::from(first + 1);
        pool.reconfigure(&c);

        assert_eq!(pool.bindings.len(), 1);
        assert_eq!(pool.snapshot()[0].duid, b"inside");
        assert_eq!(pool.offer(&ia(b"new", [0; 4])), Some(first + 2));
        assert_eq!(pool.offer(&ia(b"full", [0; 4])), None);
    }

    #[test]
    /// No partial restore.
    fn persisted_duplicate_ip_rejects_the_whole_dhcp6_file() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-duplicate-lease6-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let expiry = unix_now() + 3_600;
        let first = format!("{LEASE_HEADER}010101 00000001 2001:db8::100 {expiry}\n");
        std::fs::write(&path, &first).unwrap();
        assert_eq!(load_leases6(&path).len(), 1, "첫 줄은 유효한 임대여야 한다");

        std::fs::write(
            &path,
            format!("{first}020202 00000002 2001:db8::100 {expiry}\n"),
        )
        .unwrap();
        assert!(load_leases6(&path).is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_lease_file_with_every_entry_is_read_back() {
        let mut c = cfg();
        c.range_end = Ipv6Addr::from(u128::MAX);
        let mut pool = Lease6Pool::new(&c);
        let longest = ia(&[0xff; MAX_DUID_LEN], [0xff; 4]);
        bind(&mut pool, &longest, u128::MAX, u64::MAX, true);
        let line = pool.lease_file_text().len() - LEASE_HEADER.len();
        assert!(MAX_PERSIST_FILE >= (LEASE_HEADER.len() + MAX_LEASES * line) as u64);
    }

    #[test]
    /// Mass expiry returns the high-water buckets of the leases and the address index.
    fn dhcp6_expiry_releases_high_water_capacity() {
        let mut c = cfg();
        c.range_start = "2001:db8::10".parse().unwrap();
        c.range_end = "2001:db8::ffff:ffff".parse().unwrap();
        let mut pool = Lease6Pool::new(&c);
        let first = u128::from(c.range_start);
        let now = unix_now();
        for index in 0..20_000 {
            bind(
                &mut pool,
                &ia(&duid_for(index), [0; 4]),
                first + u128::try_from(index).unwrap(),
                now,
                true,
            );
        }
        assert!(pool.bindings.capacity() >= 20_000);

        pool.cleanup_expired(now);

        assert!(pool.bindings.is_empty());
        assert_eq!(pool.bindings.capacity(), 0);
        assert_eq!(pool.offer(&ia(b"new", [0; 4])), Some(first));
    }

    #[test]
    #[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp6_new_client_allocation_scaling -- --ignored --nocapture"]
    /// Whether new-client allocation cost grows with the lease count.
    fn bench_dhcp6_new_client_allocation_scaling() {
        const OPS: usize = 256;
        const ROUNDS: usize = 6;

        for preload in [1_000usize, 20_000] {
            for round in 0..ROUNDS {
                let mut c = cfg();
                c.range_start = "2001:db8::10".parse().unwrap();
                c.range_end = "2001:db8::ffff:ffff".parse().unwrap();
                let mut pool = Lease6Pool::new(&c);
                let first = u128::from(c.range_start);
                let expiry = unix_now() + 3_600;
                for index in 0..preload {
                    bind(
                        &mut pool,
                        &ia(&duid_for(index), [0; 4]),
                        first + u128::try_from(index).unwrap(),
                        expiry,
                        true,
                    );
                }

                let started = std::time::Instant::now();
                for index in preload..preload + OPS {
                    let ia = ia(&duid_for(index), [0; 4]);
                    let ip = std::hint::black_box(pool.offer(&ia));
                    assert_eq!(pool.lease(&ia, |_| true), ip);
                }
                let ns_per_op = started.elapsed().as_nanos() / OPS as u128;
                println!(
                    "dhcp6_allocate preload={preload} round={} ns_per_op={ns_per_op}",
                    round + 1
                );
            }
        }
    }

    #[test]
    fn allocate_prunes_expired_leases() {
        let c = cfg();
        let mut pool = Lease6Pool::new(&c);
        bind(
            &mut pool,
            &ia(b"expired", [0; 4]),
            u128::from(c.range_start),
            unix_now(),
            true,
        );

        assert!(pool.offer(&ia(b"new-client", [0; 4])).is_some());
        assert_eq!(pool.bindings.len(), 1);
    }

    #[test]
    fn persistence_roundtrip_and_snapshot() {
        let path =
            std::env::temp_dir().join(format!("onetdns-lease6-persist-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut c = cfg();
        c.lease_file = Some(path.clone());
        {
            let mut pool = Lease6Pool::new(&c);
            for iaid in [[1, 2, 3, 4], [5, 6, 7, 8]] {
                let ia = ia(b"duid-x", iaid);
                let ip = pool.offer(&ia);
                assert_eq!(pool.lease(&ia, |_| true), ip);
            }
            pool.take_save().unwrap().write().unwrap();
            let snap = pool.snapshot();
            assert_eq!(snap.len(), 2);
            assert_eq!(snap[0].duid, b"duid-x".to_vec());
            assert_eq!(snap[0].iaid, [1, 2, 3, 4]);
            assert_eq!(snap[0].ip, "2001:db8::100".parse::<Ipv6Addr>().unwrap());
            assert_eq!(snap[1].duid, b"duid-x".to_vec());
            assert_eq!(snap[1].iaid, [5, 6, 7, 8]);
            assert_eq!(snap[1].ip, "2001:db8::101".parse::<Ipv6Addr>().unwrap());
        }

        let mut pool2 = Lease6Pool::new(&c);
        let snap = pool2.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].duid, b"duid-x".to_vec());
        assert_eq!(snap[0].iaid, [1, 2, 3, 4]);
        assert_eq!(snap[0].ip, "2001:db8::100".parse::<Ipv6Addr>().unwrap());
        assert_eq!(snap[1].duid, b"duid-x".to_vec());
        assert_eq!(snap[1].iaid, [5, 6, 7, 8]);
        assert_eq!(snap[1].ip, "2001:db8::101".parse::<Ipv6Addr>().unwrap());
        pool2.cleanup_expired(snap[1].expiry_unix);
        assert!(pool2.bindings.is_empty());

        std::fs::write(
            &path,
            format!("647569642d78 2001:db8::100 {}\n", unix_now() + 60),
        )
        .unwrap();
        assert!(Lease6Pool::new(&c).snapshot().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parse_never_panics_on_malformed_bytes() {
        use crate::fuzzutil::{havoc, Rng};

        let seed = solicit(b"client-duid", [9, 9, 9, 9]).encode();
        let mut rng = Rng::new(0x6D0C_F00D_9876_5432);
        for i in 0..20_000u32 {
            let bytes = if i % 3 == 0 {
                rng.rand_bytes(300)
            } else {
                havoc(&mut rng, &seed)
            };
            let _ = Dhcp6Message::parse(&bytes);
        }
    }
}
