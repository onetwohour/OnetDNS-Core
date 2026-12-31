use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Host bits are cleared, so Eq and Hash see 10.0.0.1/8 and 10.0.0.0/8 as one network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpNet {
    network: IpAddr,

    prefix: u8,
}

impl IpNet {
    /// None for a prefix too long: clamping would open a wider range.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then(|| IpNet {
            network: mask_addr(addr, prefix),
            prefix,
        })
    }

    pub fn host(addr: IpAddr) -> Self {
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        IpNet {
            network: addr,
            prefix,
        }
    }

    pub fn is_host(&self) -> bool {
        *self == IpNet::host(self.network)
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }

    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// 0.0.0.0/0 holds no IPv6 address.
    pub fn contains(&self, addr: &IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                u32::from(net) == u32::from(*ip) & v4_mask(self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                u128::from(net) == u128::from(*ip) & v6_mask(self.prefix)
            }
            _ => false,
        }
    }
}

/// Among equal networks `longest` picks the later one.
#[derive(Clone, Debug, Default)]
pub struct NetIndex {
    v4: Vec<Bucket<u32>>,
    v6: Vec<Bucket<u128>>,
}

#[derive(Clone, Debug)]
struct Bucket<T> {
    prefix: u8,
    mask: T,
    nets: Vec<(T, u32)>,
}

impl NetIndex {
    pub fn new<'a>(nets: impl IntoIterator<Item = &'a IpNet>) -> Self {
        Self::with_positions(
            nets.into_iter()
                .enumerate()
                .map(|(position, net)| (net, position)),
        )
    }

    pub fn with_positions<'a>(nets: impl IntoIterator<Item = (&'a IpNet, usize)>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (net, position) in nets {
            let position = u32::try_from(position).expect("network lists stay under 2^32 entries");
            match net.network {
                IpAddr::V4(address) => {
                    let mask = v4_mask(net.prefix);
                    add(&mut v4, net.prefix, mask, u32::from(address), position);
                }
                IpAddr::V6(address) => {
                    let mask = v6_mask(net.prefix);
                    add(&mut v6, net.prefix, mask, u128::from(address), position);
                }
            }
        }
        Self {
            v4: sorted(v4),
            v6: sorted(v6),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[inline]
    pub fn contains(&self, addr: &IpAddr) -> bool {
        !self.is_empty() && self.longest(addr).is_some()
    }

    pub fn longest(&self, addr: &IpAddr) -> Option<(u8, usize)> {
        match addr {
            IpAddr::V4(address) => longest_in(&self.v4, u32::from(*address)),
            IpAddr::V6(address) => longest_in(&self.v6, u128::from(*address)),
        }
    }

    pub fn first(&self, addr: &IpAddr) -> Option<usize> {
        match addr {
            IpAddr::V4(address) => first_in(&self.v4, u32::from(*address)),
            IpAddr::V6(address) => first_in(&self.v6, u128::from(*address)),
        }
    }
}

trait Bits: Copy + Ord + std::ops::BitAnd<Output = Self> {}

impl Bits for u32 {}
impl Bits for u128 {}

fn add<T: Bits>(buckets: &mut Vec<Bucket<T>>, prefix: u8, mask: T, address: T, position: u32) {
    let net = (address, position);
    match buckets.iter_mut().find(|bucket| bucket.prefix == prefix) {
        Some(bucket) => bucket.nets.push(net),
        None => buckets.push(Bucket {
            prefix,
            mask,
            nets: vec![net],
        }),
    }
}

fn sorted<T: Bits>(mut buckets: Vec<Bucket<T>>) -> Vec<Bucket<T>> {
    buckets.sort_unstable_by_key(|bucket| std::cmp::Reverse(bucket.prefix));
    for bucket in &mut buckets {
        bucket.nets.sort_unstable();
        bucket.nets.shrink_to_fit();
    }
    buckets
}

/// Equal networks sit together in position order, so the latest one ends the run.
fn longest_in<T: Bits>(buckets: &[Bucket<T>], address: T) -> Option<(u8, usize)> {
    buckets.iter().find_map(|Bucket { prefix, mask, nets }| {
        let network = address & *mask;
        let end = nets.partition_point(|&(candidate, _)| candidate <= network);
        let &(candidate, position) = nets.get(end.checked_sub(1)?)?;
        (candidate == network).then_some((*prefix, position as usize))
    })
}

/// Equal networks sit together in position order, so the earliest one starts the run.
fn first_in<T: Bits>(buckets: &[Bucket<T>], address: T) -> Option<usize> {
    buckets
        .iter()
        .filter_map(|Bucket { mask, nets, .. }| {
            let network = address & *mask;
            let start = nets.partition_point(|&(candidate, _)| candidate < network);
            let &(candidate, position) = nets.get(start)?;
            (candidate == network).then_some(position as usize)
        })
        .min()
}

/// Shifting a u32 by 32 overflows.
fn v4_mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p if p >= 32 => u32::MAX,
        p => u32::MAX << (32 - p),
    }
}

fn v6_mask(prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        p if p >= 128 => u128::MAX,
        p => u128::MAX << (128 - p),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseIpNetError(String);

impl std::fmt::Display for ParseIpNetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid CIDR: {}", self.0)
    }
}

impl std::error::Error for ParseIpNetError {}

impl FromStr for IpNet {
    type Err = ParseIpNetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || ParseIpNetError(s.to_string());
        let (addr_str, prefix_str) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr_str.parse().map_err(|_| invalid())?;
        let prefix = match prefix_str {
            Some(p) => p.parse::<u8>().map_err(|_| invalid())?,
            None => return Ok(IpNet::host(addr)),
        };
        IpNet::new(addr, prefix).ok_or_else(invalid)
    }
}

pub fn mask_addr(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & v4_mask(prefix))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & v6_mask(prefix))),
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// An address someone else named must pass this, or it could probe the internal network.
pub fn is_globally_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => !is_special_v4(address),
        IpAddr::V6(address) => {
            if let Some(mapped) = embedded_v4(address) {
                return !is_special_v4(mapped);
            }
            let octets = address.octets();
            let segments = address.segments();
            !(address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] & 0xfe00) == 0xfc00
                || (octets[0] == 0x20
                    && octets[1] == 0x01
                    && octets[2] == 0x0d
                    && octets[3] == 0xb8)
                || octets[..8] == [0x01, 0x00, 0, 0, 0, 0, 0, 0]
                || (octets[0] == 0x20
                    && octets[1] == 0x01
                    && octets[2] == 0x00
                    && octets[3] == 0x02)
                || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001))
        }
    }
}

/// Mapped, 6to4 and NAT64 forms.
fn embedded_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return Some(mapped);
    }
    let segments = address.segments();
    let octets = address.octets();

    if segments[0] == 0x2002 {
        return Some(Ipv4Addr::new(octets[2], octets[3], octets[4], octets[5]));
    }

    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }

    if segments[..6] == [0, 0, 0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }
    None
}

fn is_special_v4(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    let in_net = |network: [u8; 4], prefix: u8| {
        let mask = v4_mask(prefix);
        value & mask == u32::from(Ipv4Addr::from(network)) & mask
    };

    in_net([0, 0, 0, 0], 8)
        || in_net([10, 0, 0, 0], 8)
        || in_net([100, 64, 0, 0], 10)
        || in_net([127, 0, 0, 0], 8)
        || in_net([169, 254, 0, 0], 16)
        || in_net([172, 16, 0, 0], 12)
        || in_net([192, 0, 0, 0], 24)
        || in_net([192, 0, 2, 0], 24)
        || in_net([192, 88, 99, 0], 24)
        || in_net([192, 168, 0, 0], 16)
        || in_net([198, 18, 0, 0], 15)
        || in_net([198, 51, 100, 0], 24)
        || in_net([203, 0, 113, 0], 24)
        || in_net([224, 0, 0, 0], 4)
        || in_net([240, 0, 0, 0], 4)
}

#[cfg(test)]
#[path = "../tests/unit/ipnet.rs"]
mod tests;
