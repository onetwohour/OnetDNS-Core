use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};

use onetdns_core::ipnet::IpNet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnonymizePrefixes {
    pub v4: u8,
    pub v6: u8,
}

impl AnonymizePrefixes {
    pub fn mask(self, ip: IpAddr) -> IpAddr {
        self.network(ip).network()
    }

    pub(crate) fn network(self, ip: IpAddr) -> IpNet {
        let ip = ip.to_canonical();
        let prefix = if ip.is_ipv4() { self.v4 } else { self.v6 };
        IpNet::new(ip, prefix).unwrap_or(IpNet::host(ip))
    }
}

/// One atomic, so a reader never mixes an old and a new setting.
pub(crate) struct AnonymizeState(AtomicU32);

impl AnonymizeState {
    pub(crate) fn new(prefixes: Option<AnonymizePrefixes>) -> Self {
        Self(AtomicU32::new(Self::encode(prefixes)))
    }

    pub(crate) fn load(&self) -> Option<AnonymizePrefixes> {
        Self::decode(self.0.load(Ordering::Acquire))
    }

    pub(crate) fn swap(&self, prefixes: Option<AnonymizePrefixes>) -> Option<AnonymizePrefixes> {
        Self::decode(self.0.swap(Self::encode(prefixes), Ordering::AcqRel))
    }

    fn encode(prefixes: Option<AnonymizePrefixes>) -> u32 {
        prefixes.map_or(0, |p| (1 << 16) | (u32::from(p.v4) << 8) | u32::from(p.v6))
    }

    fn decode(bits: u32) -> Option<AnonymizePrefixes> {
        (bits >> 16 != 0).then_some(AnonymizePrefixes {
            v4: (bits >> 8) as u8,
            v6: bits as u8,
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/anonymize.rs"]
mod tests;
