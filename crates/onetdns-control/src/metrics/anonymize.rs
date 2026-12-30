//! Masking client addresses to their leading bits, and the setting readers load in one step.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};

use onetdns_core::ipnet::IpNet;

/// Leading bits kept of each client address when anonymizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnonymizePrefixes {
    pub v4: u8,
    pub v6: u8,
}

impl AnonymizePrefixes {
    pub fn mask(self, ip: IpAddr) -> IpAddr {
        self.network(ip).network()
    }

    /// What anonymizing leaves of `ip`.
    pub(super) fn network(self, ip: IpAddr) -> IpNet {
        let ip = ip.to_canonical();
        let prefix = if ip.is_ipv4() { self.v4 } else { self.v6 };
        IpNet::new(ip, prefix).unwrap_or(IpNet::host(ip))
    }
}

/// One atomic, so a reader never mixes an old and a new setting.
pub(super) struct AnonymizeState(AtomicU32);

impl AnonymizeState {
    pub(super) fn new(prefixes: Option<AnonymizePrefixes>) -> Self {
        Self(AtomicU32::new(Self::encode(prefixes)))
    }

    pub(super) fn load(&self) -> Option<AnonymizePrefixes> {
        Self::decode(self.0.load(Ordering::Acquire))
    }

    /// Returns the previous setting.
    pub(super) fn swap(&self, prefixes: Option<AnonymizePrefixes>) -> Option<AnonymizePrefixes> {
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
#[path = "../../tests/unit/metrics/anonymize.rs"]
mod tests;
