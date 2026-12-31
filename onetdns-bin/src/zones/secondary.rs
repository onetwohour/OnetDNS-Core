mod admission;
mod axfr;
mod cache;
mod ixfr;
mod probe;
mod refresh;
#[cfg(test)]
#[path = "../../tests/unit/zones/secondary/testing.rs"]
mod testing;
mod xfr;

pub(crate) use cache::load_secondary_cache;
pub(crate) use refresh::{ParkedRefresh, StagedRefresh};

use std::sync::Arc;

const SECONDARY_SOURCE: &str = "secondary";
/// The catalog's name follows.
const MEMBER_SOURCE: &str = "member of ";

/// A store rebuild carries such a zone over; the refresh task decides about it.
pub(crate) fn is_transferred(zone: &onetdns_authority::Zone) -> bool {
    zone.source_name() == Some(SECONDARY_SOURCE) || is_member(zone)
}

pub(crate) fn is_member(zone: &onetdns_authority::Zone) -> bool {
    zone.source_name()
        .is_some_and(|source| source.starts_with(MEMBER_SOURCE))
}

/// RFC 6298's initial timeout and three resends, after which RFC 1122 has TCP warn.
const SOA_TIMEOUT: std::time::Duration =
    super::window::INITIAL_TIMEOUT.saturating_mul(1 + 2 + 4 + 8);

/// A refresh or retry of 0 would otherwise draw a query every round.
const MIN_CHECK_SECS: u64 = SOA_TIMEOUT.as_secs();

fn refresh_delay(refresh: u64) -> u64 {
    refresh.max(MIN_CHECK_SECS)
}

fn retry_delay(retry: u64) -> u64 {
    retry.max(MIN_CHECK_SECS)
}

/// At least a refresh and a retry, so it cannot expire between checks.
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
    tsig_key: Option<Arc<str>>,
    role: XferRole,
    /// A catalog's is the one its members are served under.
    source: Arc<str>,
}

#[derive(Clone, PartialEq, Eq)]
enum XferRole {
    Zone,
    /// It lists member zones instead of being served.
    Catalog,
    /// RFC 9432: it leaves with that catalog only.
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
            tsig_key: s.tsig_key.as_deref().map(Arc::from),
            role,
            source,
        })
    }

    /// Transferred from the catalog's primary.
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
    notified: bool,
    force_axfr: bool,
}

impl SecondaryRefreshJob {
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
#[path = "../../tests/unit/zones/secondary.rs"]
mod tests;
