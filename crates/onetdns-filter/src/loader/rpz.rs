mod triggers;

use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use onetdns_core::fs::open_regular;
use onetdns_core::{BlockResponse, CnameTarget, FilterVerdict, IpNet, NetIndex, RewriteTarget};
use onetdns_proto::master_file::split_line;
use onetdns_proto::{heap_block, Name};

use super::file::read_list;
use super::rule::is_unspecified_or_loopback;
use crate::engine::{EngineParts, RpzAction, RpzIpRule};
use triggers::Triggers;

pub fn parse_rpz_text(text: &str, parts: &mut EngineParts) {
    let mut zones = RpzZones::default();
    zones.read_text(text);
    let built = zones.build(parts, usize::MAX);
    built.expect("nothing limits these zones");
}

/// Of the rules that match, RPZ takes those of the zone read first.
#[derive(Default)]
pub(crate) struct RpzZones {
    zones: u32,
    qnames: Triggers,
    nsdnames: Triggers,
    client_ip: Vec<RpzIpRule>,
    ip: Vec<RpzIpRule>,
    nsip: Vec<RpzIpRule>,
    nets_heap: usize,
}

impl RpzZones {
    /// False when the zones take more than `room`.
    pub(super) fn read_file(&mut self, path: &Path, room: usize) -> io::Result<bool> {
        self.read(BufReader::new(open_regular(path)?), room)
    }

    fn read(&mut self, zone: impl BufRead, room: usize) -> io::Result<bool> {
        let mut reader = ZoneReader::new(self);
        let mut fits = true;
        read_list(zone, |line| {
            if fits {
                reader.line(line);
                fits = reader.zones.held() <= room;
            }
        })?;
        Ok(fits)
    }

    pub(crate) fn read_text(&mut self, text: &str) {
        let mut reader = ZoneReader::new(self);
        text.lines().for_each(|line| reader.line(line));
    }

    fn nets_held(&self) -> usize {
        let rules = [&self.client_ip, &self.ip, &self.nsip].map(Vec::capacity);
        let rule = size_of::<RpzIpRule>() + NetIndex::MOST_BYTES_A_NET;
        rules.iter().sum::<usize>() * rule + self.nets_heap
    }

    pub(super) fn held(&self) -> usize {
        self.qnames.held() + self.nsdnames.held() + self.nets_held()
    }

    /// `None` when the triggers take more than `room`.
    pub(crate) fn build(self, parts: &mut EngineParts, room: usize) -> Option<()> {
        let room = room.checked_sub(self.nets_held())?;
        let unread = self.nsdnames.held();
        parts.rpz_qnames = self.qnames.build(room.checked_sub(unread)?)?;
        let room = room.checked_sub(parts.rpz_qnames.storage_bytes())?;
        parts.rpz_nsdnames = self.nsdnames.build(room)?;
        parts.rpz_client_ip = self.client_ip;
        parts.rpz_ip = self.ip;
        parts.rpz_nsip = self.nsip;
        Some(())
    }

    fn add(&mut self, owner: &str, action: RpzAction) {
        let (encoded, mark) = owner.rsplit_once('.').unwrap_or(("", owner));
        let (names, name) = match mark {
            "rpz-client-ip" => {
                return add_net(&mut self.client_ip, &mut self.nets_heap, encoded, action)
            }
            "rpz-ip" => return add_net(&mut self.ip, &mut self.nets_heap, encoded, action),
            "rpz-nsip" => return add_net(&mut self.nsip, &mut self.nets_heap, encoded, action),
            "rpz-nsdname" => (&mut self.nsdnames, encoded),
            _ => (&mut self.qnames, owner),
        };
        if let Some((name, subdomains)) = hostname(name) {
            names.push(name, subdomains, action);
        }
    }
}

struct ZoneReader<'z> {
    zones: &'z mut RpzZones,
    zone: u32,
    origin: String,
    apex: Option<String>,
    owner: String,
    depth: usize,
    next: Field,
}

#[derive(Clone, Copy)]
enum Field {
    Owner,
    Origin,
    Type,
    Data(Data),
    Unused,
}

#[derive(Clone, Copy)]
enum Data {
    Soa,
    Cname,
    Address,
    Other,
}

impl<'z> ZoneReader<'z> {
    fn new(zones: &'z mut RpzZones) -> Self {
        let zone = zones.zones;
        zones.zones += 1;
        Self {
            zones,
            zone,
            origin: String::new(),
            apex: None,
            owner: String::new(),
            depth: 0,
            next: Field::Unused,
        }
    }

    /// No owner that RPZ knows starts with `#`, and saved copies have such a header.
    fn line(&mut self, line: &str) {
        let mut line = line.trim_end_matches(['\r', '\n']);
        if self.depth == 0 {
            line = line.strip_prefix('\u{feff}').unwrap_or(line);
            self.next = match line.as_bytes().first() {
                Some(b'#') => return,
                Some(b' ' | b'\t') => Field::Type,
                _ => Field::Owner,
            };
        }
        let mut depth = self.depth;
        split_line(line, &mut depth, |field| self.next = self.field(field));
        self.depth = depth;
    }

    /// `$INCLUDE` would read a local file.
    fn field(&mut self, field: &str) -> Field {
        match self.next {
            Field::Owner if field.eq_ignore_ascii_case("$ORIGIN") => Field::Origin,
            Field::Owner if field.starts_with('$') => Field::Unused,
            Field::Owner => {
                absolute_into(&self.origin, field, &mut self.owner);
                self.owner.make_ascii_lowercase();
                Field::Type
            }
            Field::Origin => {
                let mut origin = String::new();
                absolute_into(&self.origin, field, &mut origin);
                origin.make_ascii_lowercase();
                self.origin = origin;
                Field::Unused
            }
            Field::Type if is_ttl_or_class(field) => Field::Type,
            Field::Type => Field::Data(Data::of(field)),
            Field::Data(kind) => {
                self.record(kind, field);
                Field::Unused
            }
            Field::Unused => Field::Unused,
        }
    }

    fn record(&mut self, kind: Data, rdata: &str) {
        let apex = self.apex.get_or_insert_with(|| match kind {
            Data::Soa => self.owner.clone(),
            _ => self.origin.clone(),
        });
        let Some(owner) = below(&self.owner, apex) else {
            return;
        };
        if let Some(verdict) = kind.verdict(rdata, &self.origin) {
            let zone = self.zone;
            self.zones.add(owner, RpzAction { zone, verdict });
        }
    }
}

/// In either order (RFC 1035); a TTL starts with a digit, and no type does.
fn is_ttl_or_class(field: &str) -> bool {
    field.starts_with(|c: char| c.is_ascii_digit())
        || ["IN", "CH", "HS", "CS"]
            .iter()
            .any(|class| field.eq_ignore_ascii_case(class))
}

fn absolute_into(origin: &str, name: &str, out: &mut String) {
    out.clear();
    if name == "@" {
        out.push_str(origin);
    } else if let Some(absolute) = name.strip_suffix('.') {
        out.push_str(absolute);
    } else {
        out.push_str(name);
        if !origin.is_empty() {
            out.push('.');
            out.push_str(origin);
        }
    }
}

fn below<'a>(name: &'a str, apex: &str) -> Option<&'a str> {
    if apex.is_empty() {
        return (!name.is_empty()).then_some(name);
    }
    name.strip_suffix(apex)?.strip_suffix('.')
}

impl Data {
    fn of(rtype: &str) -> Self {
        let is = |name: &str| rtype.eq_ignore_ascii_case(name);
        if is("CNAME") {
            Self::Cname
        } else if is("A") || is("AAAA") {
            Self::Address
        } else if is("SOA") {
            Self::Soa
        } else {
            Self::Other
        }
    }

    fn verdict(self, rdata: &str, origin: &str) -> Option<FilterVerdict> {
        match self {
            Self::Cname => alias(rdata, origin),
            Self::Address => {
                let ip: IpAddr = rdata.parse().ok()?;
                Some(if is_unspecified_or_loopback(&ip) {
                    FilterVerdict::Block(BlockResponse::NxDomain)
                } else {
                    FilterVerdict::Rewrite(RewriteTarget::ip(ip))
                })
            }
            Self::Soa | Self::Other => None,
        }
    }
}

/// rpz-drop is answered as a block: clients would take silence for an outage.
fn alias(target: &str, origin: &str) -> Option<FilterVerdict> {
    let special = target.strip_suffix('.').unwrap_or(target);
    if special.eq_ignore_ascii_case("rpz-passthru") {
        return Some(FilterVerdict::Allow);
    }
    if special.eq_ignore_ascii_case("rpz-drop") {
        return Some(FilterVerdict::Block(BlockResponse::NxDomain));
    }
    if special.eq_ignore_ascii_case("rpz-tcp-only") {
        return None;
    }
    let mut absolute = String::new();
    absolute_into(origin, target, &mut absolute);
    let target = match absolute.as_str() {
        "" => return Some(FilterVerdict::Block(BlockResponse::NxDomain)),
        "*" => return Some(FilterVerdict::Block(BlockResponse::NoData)),
        name => match name.strip_prefix("*.") {
            Some(suffix) => CnameTarget::Wildcard(Name::from_str(suffix).ok()?),
            None => CnameTarget::Name(Name::from_str(name).ok()?),
        },
    };
    Some(FilterVerdict::Rewrite(RewriteTarget::Cname(target)))
}

fn add_net(rules: &mut Vec<RpzIpRule>, heap: &mut usize, encoded: &str, action: RpzAction) {
    if let Some(net) = rpz_ip_to_net(encoded) {
        let rule = RpzIpRule::new(net, action.verdict, action.zone);
        *heap += heap_block(rule.display.len()) + rule.verdict.heap_bytes();
        rules.push(rule);
    }
}

/// `*` alone covers every name.
fn hostname(name: &str) -> Option<(&str, bool)> {
    if name == "*" {
        return Some(("", true));
    }
    let (name, subdomains) = match name.strip_prefix("*.") {
        Some(parent) => (parent, true),
        None => (name, false),
    };
    let mut last = b'.';
    let whole = name.bytes().all(|byte| {
        let label_before = std::mem::replace(&mut last, byte) != b'.';
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_')
            || (byte == b'.' && label_before)
    });
    (whole && last != b'.').then_some((name, subdomains))
}

/// The prefix length, then the address with its last part first.
fn rpz_ip_to_net(encoded: &str) -> Option<IpNet> {
    let (prefix, reversed) = encoded.split_once('.')?;
    let address = match reversed_v4(reversed) {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(reversed_v6(reversed)?),
    };
    IpNet::new(address, prefix.parse().ok()?)
}

fn reversed_v4(reversed: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut labels = reversed.split('.');
    for octet in octets.iter_mut().rev() {
        let label = labels.next()?;
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = label.parse().ok()?;
    }
    labels.next().is_none().then_some(Ipv4Addr::from(octets))
}

/// `zz` stands for the zero groups that `::` leaves out.
fn reversed_v6(reversed: &str) -> Option<Ipv6Addr> {
    let labels = reversed.split('.').count();
    let mut groups = [0u16; 8];
    let mut next = groups.len();
    let mut zeros_seen = false;
    for label in reversed.split('.') {
        if label == "zz" {
            let zeros = groups
                .len()
                .checked_sub(labels - 1)
                .filter(|&zeros| zeros > 0 && !zeros_seen)?;
            zeros_seen = true;
            next = next.checked_sub(zeros)?;
        } else {
            next = next.checked_sub(1)?;
            groups[next] = u16::from_str_radix(label, 16).ok()?;
        }
    }
    (next == 0).then_some(Ipv6Addr::from(groups))
}

#[cfg(test)]
#[path = "../../tests/unit/loader/rpz.rs"]
mod tests;
