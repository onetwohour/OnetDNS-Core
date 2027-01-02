use std::cmp::Reverse;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Host bits are cleared, so Eq and Hash see 10.0.0.1/8 and 10.0.0.0/8 as one network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IpNet {
    network: IpAddr,

    prefix: u8,
}

impl Hash for IpNet {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let prefix = u64::from(self.prefix);
        match self.network {
            IpAddr::V4(ip) => state.write_u64(prefix << 32 | u64::from(ip.to_bits())),
            IpAddr::V6(ip) => {
                state.write_u128(ip.to_bits());
                state.write_u64(prefix);
            }
        }
    }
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

#[derive(Clone, Debug, Default)]
pub struct NetIndex {
    v4: Spans<u32>,
    v6: Spans<u128>,
}

#[derive(Clone, Debug)]
struct Spans<T> {
    starts: Box<[T]>,
    answers: Box<[u32]>,
}

const NO_NET: u32 = u32::MAX;

impl NetIndex {
    /// The answer changes at most where a network begins and after it ends.
    pub const MOST_BYTES_A_NET: usize = 2 * (size_of::<u128>() + size_of::<u32>());

    pub fn new<'a>(nets: impl IntoIterator<Item = &'a IpNet>) -> Self {
        Self::ranked(nets.into_iter().zip(0..), |_, _| true)
    }

    /// `takes_over(wider, narrower)` judges two that overlap; of equal ones the later is narrower.
    pub fn ranked<'a>(
        nets: impl IntoIterator<Item = (&'a IpNet, usize)>,
        takes_over: impl Fn(usize, usize) -> bool,
    ) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for (net, position) in nets {
            match net.network {
                IpAddr::V4(address) => {
                    let first = u32::from(address);
                    v4.push((first, Reverse(first | !v4_mask(net.prefix)), position));
                }
                IpAddr::V6(address) => {
                    let first = u128::from(address);
                    v6.push((first, Reverse(first | !v6_mask(net.prefix)), position));
                }
            }
        }
        Self {
            v4: Spans::new(v4, &takes_over),
            v6: Spans::new(v6, &takes_over),
        }
    }

    #[inline]
    pub fn contains(&self, addr: &IpAddr) -> bool {
        self.find(addr).is_some()
    }

    #[inline]
    pub fn find(&self, addr: &IpAddr) -> Option<usize> {
        match addr {
            IpAddr::V4(address) => self.v4.find(u32::from(*address)),
            IpAddr::V6(address) => self.v6.find(u128::from(*address)),
        }
    }
}

trait Address: Copy + Ord {
    fn next(self) -> Option<Self>;
}

impl Address for u32 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Address for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl<T> Default for Spans<T> {
    fn default() -> Self {
        Self {
            starts: Box::default(),
            answers: Box::default(),
        }
    }
}

impl<T: Address> Spans<T> {
    fn new(
        mut nets: Vec<(T, Reverse<T>, usize)>,
        takes_over: &impl Fn(usize, usize) -> bool,
    ) -> Self {
        nets.sort_unstable();
        let (mut starts, mut answers) = (Vec::new(), Vec::new());
        let mut answers_from = |start: T, answer: Option<usize>| {
            let answer = answer.map_or(NO_NET, |position| {
                u32::try_from(position).expect("network lists stay under 2^32 entries")
            });
            if starts.last() == Some(&start) {
                starts.pop();
                answers.pop();
            }
            if answers.last().copied().unwrap_or(NO_NET) != answer {
                starts.push(start);
                answers.push(answer);
            }
        };
        let mut around: Vec<(T, usize)> = Vec::new();
        for (first, Reverse(last), position) in nets {
            while let Some((ended, _)) = around.pop_if(|(last, _)| *last < first) {
                if let Some(next) = ended.next() {
                    answers_from(next, around.last().map(|&(_, answer)| answer));
                }
            }
            let answer = match around.last() {
                Some(&(_, wider)) if !takes_over(wider, position) => wider,
                _ => position,
            };
            answers_from(first, Some(answer));
            around.push((last, answer));
        }
        while let Some((ended, _)) = around.pop() {
            if let Some(next) = ended.next() {
                answers_from(next, around.last().map(|&(_, answer)| answer));
            }
        }
        Self {
            starts: starts.into_boxed_slice(),
            answers: answers.into_boxed_slice(),
        }
    }

    #[inline]
    fn find(&self, address: T) -> Option<usize> {
        let after = self.starts.partition_point(|&start| start <= address);
        let answer = *self.answers.get(after.checked_sub(1)?)?;
        (answer != NO_NET).then_some(answer as usize)
    }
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
            Some(p) => crate::from_decimal(p).ok_or_else(invalid)?,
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
