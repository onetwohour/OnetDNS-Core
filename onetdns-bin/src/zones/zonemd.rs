//! RFC 8976.

use onetdns_config::Config;
use onetdns_dnssec::{verify_zonemd, ZonemdResult};
use onetdns_proto::{Name, Record, RecordType};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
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

    /// A digest it has is brought up to date when the zone is saved.
    pub(crate) fn misses_digest<'r>(
        self,
        records: impl IntoIterator<Item = &'r Record>,
        apex: &Name,
    ) -> bool {
        self.check && self.reject_absence && !onetdns_dnssec::has_zonemd(records, apex)
    }
}

/// A mismatch means the zone changed in transit.
pub(crate) fn zonemd_ok(zone: &onetdns_authority::Zone, policy: ZonemdPolicy) -> bool {
    if !policy.check {
        return true;
    }
    let (apex, serial) = (zone.origin(), zone.soa().serial);
    let origin = apex.to_ascii_lower();
    let checked = match zone.rrset_ttl(apex, RecordType::ZONEMD) {
        Some(_) => zone
            .unpack(|_| false)
            .map(|records| verify_zonemd(&records, apex, serial)),
        None => Ok(ZonemdResult::Absent),
    };
    match checked {
        Ok(ZonemdResult::Verified) => {
            onetdns_core::info!(event = "authority.zonemd_verified", origin = %origin, "ZONEMD verification passed");
            true
        }
        Ok(ZonemdResult::Absent) => {
            if policy.reject_absence {
                onetdns_core::error!(event = "authority.zonemd_missing_rejected", origin = %origin, "DNS zone rejected because it has no ZONEMD record, as configured");
                false
            } else {
                onetdns_core::warn!(event = "authority.zonemd_missing_allowed", origin = %origin, "DNS zone has no ZONEMD record but was accepted, as configured");
                true
            }
        }
        Ok(other) => {
            onetdns_core::error!(event = "authority.zonemd_failed", origin = %origin, result = ?other, "ZONEMD verification failed; not serving the DNS zone");
            false
        }
        Err(error) => {
            onetdns_core::error!(event = "authority.zonemd_failed", origin = %origin, %error, "Could not verify ZONEMD; not serving the DNS zone");
            false
        }
    }
}
