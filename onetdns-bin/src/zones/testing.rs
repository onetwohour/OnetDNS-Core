//! Fixtures the tests of several modules share.

use std::sync::Arc;

pub(super) fn tiny_zone_text(origin: &str, serial: u32) -> String {
    format!("$ORIGIN {origin}.\n@ IN SOA ns admin {serial} 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n")
}

pub(super) fn tiny_zone(origin: &str, serial: u32) -> onetdns_authority::Zone {
    onetdns_authority::parse_zone(&tiny_zone_text(origin, serial), origin).unwrap()
}

/// `zone` as the config serves it from `file`.
pub(super) fn kept_in(
    zone: onetdns_authority::Zone,
    file: &std::path::Path,
) -> onetdns_authority::Zone {
    let origin = zone.origin().to_ascii_lower();
    zone.with_home(onetdns_authority::source::ZoneHome {
        source: None,
        file: Some(file.into()),
        origin: Some(origin.into()),
    })
}

/// Zone state serving `store`, whose NOTIFY queue sends nothing, so a test can read what was queued.
pub(super) fn serving(
    store: onetdns_authority::ZoneStore,
    catalog_serials: super::CatalogSerials,
) -> super::ZoneState {
    super::ZoneState {
        store: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(store))),
        signers: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(Vec::new()))),
        journal: Arc::default(),
        notify: super::notify::NotifySender::queue_only(),
        watchers: Arc::default(),
        catalog_serials: Arc::new(catalog_serials),
        parked_refresh: Arc::default(),
    }
}
