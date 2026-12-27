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
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use onetdns_core::MutexExt;

    use crate::metrics::testing::{ask, with_store};
    use crate::metrics::{channel, Action, PersistOpts, RecorderOpts};

    #[test]
    fn anonymizing_keeps_the_configured_leading_bits() {
        let mask = |v4, v6, ip: &str| {
            AnonymizePrefixes { v4, v6 }
                .mask(ip.parse().unwrap())
                .to_string()
        };
        assert_eq!(mask(24, 48, "203.0.113.45"), "203.0.113.0");
        assert_eq!(mask(16, 48, "203.0.113.45"), "203.0.0.0");
        assert_eq!(mask(24, 48, "2001:db8:1:2:3:4:5:6"), "2001:db8:1::");
        assert_eq!(mask(24, 64, "2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(mask(24, 48, "::ffff:203.0.113.45"), "203.0.113.0");
        assert_eq!(mask(0, 0, "203.0.113.45"), "0.0.0.0");
        for setting in [
            None,
            Some(AnonymizePrefixes { v4: 0, v6: 0 }),
            Some(AnonymizePrefixes { v4: 31, v6: 64 }),
        ] {
            assert_eq!(AnonymizeState::new(setting).load(), setting);
        }
    }

    #[test]
    /// Turning anonymization on masks what was recorded before as well as what comes after.
    fn anonymizing_masks_recorded_clients_too() {
        let (recorder, stats) =
            channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        ask(&recorder, "before.example", Action::Resolved, true);
        ask(&recorder, "stat-only.example", Action::Resolved, false);
        recorder.reconfigure(
            true,
            Some(AnonymizePrefixes { v4: 16, v6: 48 }),
            vec![],
            100,
            0,
            0,
        );
        ask(&recorder, "after.example", Action::Resolved, true);
        // Answered after the collector has handled everything sent before.
        recorder.export_state(usize::MAX).unwrap();
        let clients: Vec<String> = stats
            .recent
            .lock_recover()
            .iter()
            .map(|(_, record)| record.client().to_string())
            .collect();
        assert_eq!(clients, ["192.0.0.0", "192.0.0.0"]);
        assert_eq!(stats.top(10).clients, [("192.0.0.0/16".to_string(), 3)]);
    }

    #[test]
    /// Started with anonymization on, the recorder masks what it loads from disk and what a
    /// predecessor hands over, and rewrites what is on disk.
    fn an_anonymizing_recorder_masks_loaded_and_carried_clients() {
        let dir = ScratchDir::new();
        let persist = PersistOpts {
            stats_file: Some(dir.join("stats.json")),
            ..with_store(&dir)
        };
        let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), persist.clone());
        ask(&old, "saved.example", Action::Resolved, true);
        let carried = old.export_state(usize::MAX).unwrap();
        old_stats.flush_persisted().unwrap();
        drop((old, old_stats));

        let opts = RecorderOpts {
            anonymize: Some(AnonymizePrefixes { v4: 24, v6: 48 }),
            ..RecorderOpts::default()
        };
        let (new, stats) = channel(64, 100, 0, opts, persist.clone());
        new.merge_state(&carried, &PersistOpts::default()).unwrap();
        for (_, record) in stats.recent.lock_recover().iter() {
            assert_eq!(record.client().to_string(), "192.0.2.0");
        }
        assert_eq!(stats.top(10).clients, [("192.0.2.0/24".to_string(), 2)]);
        let text = std::fs::read_to_string(persist.stats_file.as_ref().unwrap()).unwrap();
        assert!(!text.contains("192.0.2.1"), "{text}");
        assert!(text.contains("192.0.2.0"), "{text}");
        new.save_now().unwrap();
        let mut hits = crate::querylog::store::Hits::default();
        crate::querylog::store::search(
            &stats.disk.lock_recover().clone().unwrap().catalog(),
            &crate::querylog::LogQuery::default(),
            usize::MAX,
            u64::MAX,
            &mut hits,
        );
        let clients: Vec<String> = hits.iter().map(|(_, r)| r.client().to_string()).collect();
        assert_eq!(clients, ["192.0.2.0"], "저장소에 전체 주소가 남았다");
        drop((new, stats));
    }
}
