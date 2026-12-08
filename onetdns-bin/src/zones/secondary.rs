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
pub(crate) use refresh::refresh_restart;

use std::sync::Arc;

struct XferEntry {
    /// Lowercase.
    name: onetdns_proto::Name,
    /// `name` as text; NOTIFY and the refresh schedule look zones up by it.
    origin: String,
    file: Option<std::path::PathBuf>,
    primary: std::net::IpAddr,
    port: u16,
    tsig_key: Option<String>,
    role: XferRole,
}

#[derive(Clone, PartialEq, Eq)]
enum XferRole {
    /// A secondary zone from the config.
    Zone,
    /// A catalog zone from the config; it lists member zones instead of being served.
    Catalog,
    /// A zone the named catalog listed. RFC 9432: it leaves with that catalog only.
    Member(String),
}

impl XferEntry {
    fn from_cfg(s: &onetdns_config::SecondaryZone, role: XferRole) -> Option<XferEntry> {
        let name = onetdns_proto::Name::from_str(&s.origin)
            .ok()?
            .to_ascii_lower_name()
            .into_owned();
        Some(XferEntry {
            origin: name.to_ascii_lower(),
            name,
            file: s.file.clone(),
            primary: s.primary?,
            port: s.primary_port.unwrap_or(53),
            tsig_key: s.tsig_key.clone(),
            role,
        })
    }

    fn is_catalog(&self) -> bool {
        self.role == XferRole::Catalog
    }
}

struct SecondaryRefreshJob {
    entry: Arc<XferEntry>,
    current_serial: Option<u32>,
    had_zone: bool,
    refresh: u64,
    retry: u64,
    /// The held zone is dropped past this.
    expire: u64,
    /// Set by NOTIFY, and while the zone is not held yet.
    priority: bool,
    force_axfr: bool,
}

impl SecondaryRefreshJob {
    /// The SOA timers stand until the held zone's are read.
    fn new(entry: Arc<XferEntry>, priority: bool) -> Self {
        SecondaryRefreshJob {
            entry,
            current_serial: None,
            had_zone: false,
            refresh: 300,
            retry: 60,
            expire: 86_400,
            priority,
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
        assert_eq!(entry.origin, "mixed.secondary.test");
        assert_eq!(
            entry.name,
            onetdns_proto::Name::from_str("mixed.secondary.test").unwrap(),
            "질의에 쓰는 이름도 소문자여야 합니다"
        );
    }
}
