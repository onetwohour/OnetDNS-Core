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

#[derive(Clone, PartialEq, Eq)]
struct XferEntry {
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
        Some(XferEntry {
            origin: onetdns_proto::Name::from_str(&s.origin)
                .ok()?
                .to_ascii_lower(),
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
    entry: XferEntry,
    current_serial: Option<u32>,
    had_zone: bool,
    last_ok: u64,
    refresh: u64,
    retry: u64,
    /// The held zone is dropped past this.
    expire: u64,
    /// Set by NOTIFY.
    priority: bool,

    force_axfr: bool,
}

fn secondary_entry_is_current(entries: &[XferEntry], job: &SecondaryRefreshJob) -> bool {
    entries.iter().any(|entry| entry == &job.entry)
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
        assert_eq!(
            XferEntry::from_cfg(&config, XferRole::Zone).unwrap().origin,
            "mixed.secondary.test"
        );
    }

    #[test]
    fn stale_secondary_job_requires_an_exact_configuration_match() {
        let entry = XferEntry {
            origin: "exact.secondary.test".to_string(),
            file: Some(std::path::PathBuf::from("secondary.zone")),
            primary: "192.0.2.53".parse().unwrap(),
            port: 53,
            tsig_key: Some("transfer-key".to_string()),
            role: XferRole::Zone,
        };
        let job = SecondaryRefreshJob {
            entry: entry.clone(),
            current_serial: Some(1),
            had_zone: true,
            last_ok: 0,
            refresh: 300,
            retry: 60,
            expire: 86_400,
            priority: false,
            force_axfr: false,
        };
        assert!(secondary_entry_is_current(
            std::slice::from_ref(&entry),
            &job
        ));

        let mut changed_key = entry.clone();
        changed_key.tsig_key = Some("replacement-key".to_string());
        assert!(!secondary_entry_is_current(&[changed_key], &job));

        let mut changed_file = entry;
        changed_file.file = Some(std::path::PathBuf::from("replacement.zone"));
        assert!(!secondary_entry_is_current(&[changed_file], &job));
    }
}
