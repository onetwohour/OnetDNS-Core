//! The ZONEMD check (RFC 8976) that every way a zone loads goes through.

use onetdns_config::Config;
use onetdns_proto::{Name, Record};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
/// How ZONEMD is checked before a zone loads; the same for zones from files, directories, external
/// stores, and zone transfers.
pub(crate) struct ZonemdPolicy {
    pub(super) check: bool,
    pub(super) reject_absence: bool,
}

impl ZonemdPolicy {
    pub(crate) fn of(cfg: &Config) -> Self {
        ZonemdPolicy {
            check: cfg.zonemd_check,
            reject_absence: cfg.zonemd_reject_absence,
        }
    }

    /// Whether the next load would refuse a zone of `records` for having no digest. A digest it has
    /// is brought up to date when the zone is saved.
    pub(crate) fn misses_digest(self, records: &[Record], apex: &Name) -> bool {
        self.check && self.reject_absence && !onetdns_dnssec::has_zonemd(records, apex)
    }
}

/// A mismatch means the zone changed in transit.
pub(crate) fn zonemd_ok(zone: &onetdns_authority::Zone, policy: ZonemdPolicy) -> bool {
    if !policy.check {
        return true;
    }
    let records = zone.axfr_records();
    let serial = records
        .iter()
        .find_map(|r| match &r.rdata {
            onetdns_proto::RData::Soa(s) => Some(s.serial),
            _ => None,
        })
        .unwrap_or(0);
    let origin = zone.origin().to_ascii_lower();
    match onetdns_dnssec::verify_zonemd(&records, zone.origin(), serial) {
        onetdns_dnssec::ZonemdResult::Verified => {
            onetdns_core::info!(event = "authority.zonemd_verified", origin = %origin, "ZONEMD verification passed");
            true
        }
        onetdns_dnssec::ZonemdResult::Absent => {
            if policy.reject_absence {
                onetdns_core::error!(event = "authority.zonemd_missing_rejected", origin = %origin, "DNS zone rejected because it has no ZONEMD record, as configured");
                false
            } else {
                onetdns_core::warn!(event = "authority.zonemd_missing_allowed", origin = %origin, "DNS zone has no ZONEMD record but was accepted, as configured");
                true
            }
        }
        other => {
            onetdns_core::error!(event = "authority.zonemd_failed", origin = %origin, result = ?other, "ZONEMD verification failed; not serving the DNS zone");
            false
        }
    }
}
