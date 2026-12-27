//! Secondary zones: transferred from the primary by AXFR and IXFR, refreshed when the SOA serial
//! says so.

mod admission;
mod axfr;
mod cache;
mod ixfr;
mod probe;
mod refresh;
#[cfg(test)]
mod testing;
mod xfr;

pub(crate) use cache::load_secondary_cache;
pub(crate) use refresh::{ParkedRefresh, StagedRefresh};

use std::sync::Arc;

/// The source name of a zone a configured secondary transferred.
const SECONDARY_SOURCE: &str = "secondary";
/// Starts the source name of a zone a catalog listed; the catalog's name follows.
const MEMBER_SOURCE: &str = "member of ";

/// Whether a refresh task transferred `zone`. Such a zone is the task's, not the config's: a store
/// rebuild carries it over as it is, and the task that starts next keeps it or stops serving it.
pub(crate) fn is_transferred(zone: &onetdns_authority::Zone) -> bool {
    zone.source_name() == Some(SECONDARY_SOURCE) || is_member(zone)
}

/// Whether `zone` is served because a catalog this server follows lists it.
pub(crate) fn is_member(zone: &onetdns_authority::Zone) -> bool {
    zone.source_name()
        .is_some_and(|source| source.starts_with(MEMBER_SOURCE))
}

/// How long an SOA query may go unanswered before its check fails: from RFC 6298's initial timeout,
/// long enough for three resends each awaited in full, the count after which RFC 1122 has TCP warn
/// that its peer may be unreachable (R1).
const SOA_TIMEOUT: std::time::Duration =
    super::window::INITIAL_TIMEOUT.saturating_mul(1 + 2 + 4 + 8);

/// A zone is asked at most once per SOA timeout: the window to its primary is sized for that, and a
/// primary sending a refresh or retry of 0 would otherwise draw a query every round.
const MIN_CHECK_SECS: u64 = SOA_TIMEOUT.as_secs();

/// Seconds until the next check after one that succeeded.
fn refresh_delay(refresh: u64) -> u64 {
    refresh.max(MIN_CHECK_SECS)
}

/// Seconds until the next check after one that failed.
fn retry_delay(retry: u64) -> u64 {
    retry.max(MIN_CHECK_SECS)
}

/// How long a zone is served after its last good check: its SOA expire, but no less than a
/// refresh and a retry, so it cannot expire between the checks scheduled to keep it.
fn served_for(soa: &onetdns_proto::Soa) -> u64 {
    let checks = refresh_delay(u64::from(soa.refresh)) + retry_delay(u64::from(soa.retry));
    u64::from(soa.expire).max(checks)
}

struct XferEntry {
    /// Lowercase; NOTIFY and the refresh schedule look zones up by it.
    name: onetdns_proto::Name,
    file: Option<std::path::PathBuf>,
    primary: std::net::IpAddr,
    port: u16,
    tsig_key: Option<String>,
    role: XferRole,
    /// The source name its zone is served under; a catalog's is the one its members are served
    /// under.
    source: Arc<str>,
}

#[derive(Clone, PartialEq, Eq)]
enum XferRole {
    /// A secondary zone from the config.
    Zone,
    /// A catalog zone from the config; it lists member zones instead of being served.
    Catalog,
    /// A zone the named catalog listed. RFC 9432: it leaves with that catalog only.
    Member(onetdns_proto::Name),
}

impl XferEntry {
    fn from_cfg(s: &onetdns_config::SecondaryZone, role: XferRole) -> Option<XferEntry> {
        let name = onetdns_proto::Name::from_str(&s.origin)
            .ok()?
            .to_ascii_lower_name()
            .into_owned();
        let source = if role == XferRole::Catalog {
            Arc::from(format!("{MEMBER_SOURCE}{}", name.to_ascii_lower()))
        } else {
            Arc::from(SECONDARY_SOURCE)
        };
        Some(XferEntry {
            name,
            file: s.file.clone(),
            primary: s.primary?,
            port: s.primary_port.unwrap_or(53),
            tsig_key: s.tsig_key.clone(),
            role,
            source,
        })
    }

    /// The entry of a zone this catalog lists; it is transferred from the catalog's primary.
    fn member(&self, name: onetdns_proto::Name) -> XferEntry {
        XferEntry {
            name,
            file: None,
            primary: self.primary,
            port: self.port,
            tsig_key: self.tsig_key.clone(),
            role: XferRole::Member(self.name.clone()),
            source: self.source.clone(),
        }
    }

    fn is_catalog(&self) -> bool {
        self.role == XferRole::Catalog
    }

    fn primary_addr(&self) -> std::net::SocketAddr {
        std::net::SocketAddr::new(self.primary, self.port)
    }
}

struct SecondaryRefreshJob {
    entry: Arc<XferEntry>,
    current_serial: Option<u32>,
    refresh: u64,
    retry: u64,
    /// Set by NOTIFY, and while the zone is not held.
    priority: bool,
    /// A NOTIFY asked for this check.
    notified: bool,
    force_axfr: bool,
}

impl SecondaryRefreshJob {
    /// The SOA timers stand until the held zone's are read.
    fn new(entry: Arc<XferEntry>, notified: bool) -> Self {
        SecondaryRefreshJob {
            entry,
            current_serial: None,
            refresh: 300,
            retry: 60,
            priority: notified,
            notified,
            force_axfr: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Otherwise NOTIFY would not find the zone.
    fn secondary_scheduler_key_matches_notify_name_canonical_form() {
        let config = onetdns_config::SecondaryZone {
            origin: "MiXeD.Secondary.Test.".to_string(),
            file: None,
            primary: Some("192.0.2.53".parse().unwrap()),
            primary_port: Some(53),
            tsig_key: None,
        };
        let entry = XferEntry::from_cfg(&config, XferRole::Zone).unwrap();
        assert_eq!(
            entry.name,
            onetdns_proto::Name::from_str("mixed.secondary.test").unwrap(),
            "일정의 키와 질의에 쓰는 이름은 소문자여야 합니다"
        );
    }

    #[test]
    fn soa_timers_stand_but_no_zone_is_asked_twice_within_the_soa_timeout() {
        let floor = SOA_TIMEOUT.as_secs();
        assert_eq!(
            (refresh_delay(0), retry_delay(0)),
            (floor, floor),
            "0 을 보내는 프라이머리도 SOA 시간 제한마다 한 번만 묻습니다"
        );
        assert_eq!(
            (refresh_delay(u64::from(u32::MAX)), retry_delay(7_200)),
            (u64::from(u32::MAX), 7_200),
            "얼마나 오래 확인하지 않을지는 프라이머리가 정합니다"
        );
    }
}
