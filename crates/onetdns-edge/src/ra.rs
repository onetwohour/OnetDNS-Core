//! IPv6 router advertisements carrying a prefix, sent periodically and in answer to router
//! solicitations. Needs a raw socket, so it runs only on Linux.
//!
//! Checking received solicitations is the whole of its safety: without the hop limit, source scope,
//! and checksum checks, packets from off-link would get answers.

#[cfg(target_os = "linux")]
mod linux;

use std::net::Ipv6Addr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const ICMP6_RA: u8 = 134;
const ICMP6_RS: u8 = 133;
/// Neighbor discovery must not be fragmented (RFC 6980), so an advertisement fits the IPv6 minimum
/// MTU after the 40-byte header.
const MAX_RA_LEN: usize = 1280 - 40;

#[derive(Debug, Clone)]
pub struct RaConfig {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,

    /// M flag: get addresses from DHCPv6.
    pub managed: bool,

    /// O flag: get other settings from DHCPv6.
    pub other: bool,
    /// 0 means not a default router.
    pub router_lifetime: u16,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub mtu: Option<u32>,

    /// Sent as the RDNSS option (RFC 8106); empty leaves it out.
    pub dns: Vec<Ipv6Addr>,

    /// Sent as Encrypted DNS options, in priority order, as far as they fit.
    pub dnr: Vec<crate::dnr::Instance<Ipv6Addr>>,

    /// Sent as the source link-layer address option.
    pub source_mac: Option<[u8; 6]>,

    /// Seconds between advertisements; 0 turns advertising off.
    pub interval: u64,

    pub interface_index: u32,
}

impl Default for RaConfig {
    /// No prefix means no advertisements.
    fn default() -> Self {
        RaConfig {
            prefix: Ipv6Addr::UNSPECIFIED,
            prefix_len: 64,
            managed: false,
            other: false,
            router_lifetime: 1800,
            valid_lifetime: 86_400,
            preferred_lifetime: 14_400,
            mtu: None,
            dns: Vec::new(),
            dnr: Vec::new(),
            source_mac: None,
            interval: 600,
            interface_index: 0,
        }
    }
}

/// Options not configured are left out.
pub(crate) fn build_ra(cfg: &RaConfig) -> Vec<u8> {
    let mut m = Vec::with_capacity(64);
    m.push(ICMP6_RA);
    m.push(0);
    m.extend_from_slice(&0u16.to_be_bytes());
    m.push(64);
    let flags = (u8::from(cfg.managed) << 7) | (u8::from(cfg.other) << 6);
    m.push(flags);
    m.extend_from_slice(&cfg.router_lifetime.to_be_bytes());
    m.extend_from_slice(&0u32.to_be_bytes());
    m.extend_from_slice(&0u32.to_be_bytes());

    if let Some(mac) = cfg.source_mac {
        m.push(1);
        m.push(1);
        m.extend_from_slice(&mac);
    }

    if let Some(mtu) = cfg.mtu {
        m.push(5);
        m.push(1);
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend_from_slice(&mtu.to_be_bytes());
    }

    // The length byte counts 8-byte units, so one option holds 127 addresses at most; the config
    // allows fewer.
    if !cfg.dns.is_empty() {
        let servers = &cfg.dns[..cfg.dns.len().min(127)];
        m.push(25);
        m.push(1 + 2 * servers.len() as u8);
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend_from_slice(&rdnss_lifetime(cfg.interval).to_be_bytes());
        for server in servers {
            m.extend_from_slice(&server.octets());
        }
    }

    if !cfg.prefix.is_unspecified() {
        m.push(3);
        m.push(4);
        m.push(cfg.prefix_len);

        m.push(0b1100_0000);
        m.extend_from_slice(&cfg.valid_lifetime.to_be_bytes());
        m.extend_from_slice(&cfg.preferred_lifetime.to_be_bytes());
        m.extend_from_slice(&0u32.to_be_bytes());
        m.extend_from_slice(&cfg.prefix.octets());
    }

    // RFC 9463 asks for the same lifetime floor as RDNSS.
    let lifetime = rdnss_lifetime(cfg.interval);
    for option in cfg.dnr.iter().filter_map(|instance| instance.ra(lifetime)) {
        if m.len() + option.len() <= MAX_RA_LEN {
            m.extend_from_slice(&option);
        }
    }
    m
}

/// Encrypted DNS options in an advertisement `build_ra` made.
fn dnr_option_count(ra: &[u8]) -> usize {
    let mut count = 0;
    let mut offset = 16;
    while let Some(&[kind, units]) = ra.get(offset..offset + 2) {
        count += usize::from(kind == crate::dnr::RA_ENCRYPTED_DNS);
        offset += usize::from(units).max(1) * 8;
    }
    count
}

/// RFC 8106 asks for at least three advertisement intervals, so one lost advertisement does not
/// expire the servers.
fn rdnss_lifetime(interval: u64) -> u32 {
    u32::try_from(interval.saturating_mul(3)).unwrap_or(u32::MAX)
}

#[cfg_attr(not(test), allow(dead_code))]
/// Includes the pseudo-header.
pub(crate) fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut add = |bytes: &[u8]| {
        let mut i = 0;
        while i + 1 < bytes.len() {
            sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
            i += 2;
        }
        if i < bytes.len() {
            sum += (bytes[i] as u32) << 8;
        }
    };
    add(&src.octets());
    add(&dst.octets());
    add(&(payload.len() as u32).to_be_bytes());
    add(&[0, 0, 0, 58]);
    add(payload);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
/// Every option length must walk exactly to the end; a zero length or leftover bytes fail it.
pub(crate) fn is_router_solicitation(icmp: &[u8]) -> bool {
    if icmp.len() < 8 || icmp[0] != ICMP6_RS || icmp[1] != 0 || icmp[4..8] != [0, 0, 0, 0] {
        return false;
    }
    let mut offset = 8usize;
    while offset < icmp.len() {
        if offset + 2 > icmp.len() {
            return false;
        }
        let units = icmp[offset + 1] as usize;
        if units == 0 {
            return false;
        }
        let option_len = units.saturating_mul(8);
        if offset.saturating_add(option_len) > icmp.len() {
            return false;
        }
        offset += option_len;
    }
    offset == icmp.len()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Hop limit 255 is the only proof the packet crossed no router; without it, the source scope, and
/// the checksum, off-link senders could drive this server.
///
/// An unspecified source must not carry a link-layer address option, which the spec forbids.
fn valid_router_solicitation_context(
    icmp: &[u8],
    source: Ipv6Addr,
    destination: Ipv6Addr,
    hop_limit: i32,
    received_ifindex: u32,
    expected_ifindex: u32,
) -> bool {
    if !is_router_solicitation(icmp)
        || hop_limit != 255
        || (expected_ifindex != 0 && received_ifindex != expected_ifindex)
        || !(source.is_unspecified() || source.is_unicast_link_local())
        || icmpv6_checksum(&source, &destination, icmp) != 0
    {
        return false;
    }

    if source.is_unspecified() {
        let mut offset = 8usize;
        while offset < icmp.len() {
            if icmp[offset] == 1 {
                return false;
            }
            offset += (icmp[offset + 1] as usize) * 8;
        }
    }
    true
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
/// Option 1 holds only a 6-byte Ethernet address, so devices with other lengths are filtered here.
/// An all-zero address means none and is left out.
fn parse_link_layer_address(text: &str) -> Option<[u8; 6]> {
    onetdns_core::mac::parse_mac(text).filter(|mac| *mac != [0; 6])
}

#[cfg(target_os = "linux")]
/// With a size cap.
fn read_sysfs_entry(path: &std::path::Path) -> Option<String> {
    /// Neither an interface index nor an address is longer.
    const MAX_SYSFS_ENTRY: u64 = 128;

    onetdns_core::fs::read_text_limited(path, MAX_SYSFS_ENTRY).ok()
}

#[cfg(target_os = "linux")]
/// Reads sysfs: an ioctl would need the request number and struct offsets pinned by hand, and those
/// vary by architecture. `interface_index` 0 means no device was chosen. None when the device or
/// its address cannot be found.
fn interface_mac(interface_index: u32) -> Option<[u8; 6]> {
    if interface_index == 0 {
        return None;
    }
    for entry in std::fs::read_dir("/sys/class/net").ok()?.flatten() {
        let dir = entry.path();
        let matches = read_sysfs_entry(&dir.join("ifindex"))
            .and_then(|text| text.trim().parse::<u32>().ok())
            .is_some_and(|index| index == interface_index);
        if matches {
            return parse_link_layer_address(&read_sysfs_entry(&dir.join("address"))?);
        }
    }
    None
}

/// Does not start without an interval or a prefix. The socket opens before the thread, so a start
/// that cannot open it fails. Nothing goes out before `announce` is set: hosts keep what an
/// advertisement told them for its lifetimes, so one from a change that is undone stays with them.
pub fn spawn_ra(
    cfg: RaConfig,
    shutdown: Arc<AtomicBool>,
    announce: Arc<AtomicBool>,
) -> std::io::Result<Option<std::thread::JoinHandle<()>>> {
    if cfg.interval == 0 || cfg.prefix.is_unspecified() {
        return Ok(None);
    }

    // With the link-layer address, hosts use the default route without a neighbor solicitation
    // round trip.
    #[cfg(target_os = "linux")]
    let cfg = RaConfig {
        source_mac: cfg
            .source_mac
            .or_else(|| interface_mac(cfg.interface_index)),
        ..cfg
    };

    let pkt = build_ra(&cfg);
    let dnr = dnr_option_count(&pkt);
    onetdns_core::info!(
        event = "ra.packet_built",
        bytes = pkt.len(),
        ifindex = cfg.interface_index,
        interval = cfg.interval,
        dnr,
        "Built the IPv6 router advertisement packet"
    );
    if dnr < cfg.dnr.len() {
        onetdns_core::warn!(
            event = "ra.dnr_left_out",
            left_out = cfg.dnr.len() - dnr,
            "Left encrypted DNS announcements out of router advertisements to keep them within 1280 bytes; fewer ra_dns addresses make room"
        );
    }
    #[cfg(target_os = "linux")]
    {
        let socket = linux::Socket::open(cfg.interface_index)?;
        std::thread::Builder::new()
            .name("ra".into())
            .spawn(move || {
                linux::run(&socket, &cfg, &shutdown, &announce, || {
                    linux::send(&socket, &pkt, cfg.interface_index);
                });
            })
            .map(Some)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pkt, shutdown, announce);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Router advertisements need a raw ICMPv6 socket and are available only on Linux",
        ))
    }
}

#[cfg(test)]
#[path = "../tests/unit/ra.rs"]
mod tests;
