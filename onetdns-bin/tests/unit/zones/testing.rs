//! Fixtures the tests of several modules share.

use std::sync::Arc;

use onetdns_config::Config;
use onetdns_core::MutexExt;

use super::{read_sources, CatalogSerials, SourceRead, ZoneState};
use crate::native::config::build_authority_settings;

pub(super) fn tiny_zone_text(origin: &str, serial: u32) -> String {
    format!("$ORIGIN {origin}.\n@ IN SOA ns admin {serial} 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n")
}

pub(super) fn tiny_zone(origin: &str, serial: u32) -> onetdns_authority::Zone {
    onetdns_authority::parse_zone(&tiny_zone_text(origin, serial), origin).unwrap()
}

pub(crate) fn master_text(zone: &onetdns_authority::Zone) -> String {
    let mut text = Vec::new();
    zone.write_master_file(false, &mut text).unwrap();
    String::from_utf8(text).unwrap()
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
    catalog_serials: CatalogSerials,
) -> ZoneState {
    ZoneState {
        store: Arc::new(onetdns_core::SnapshotCell::from_pointee(store)),
        signers: Arc::new(onetdns_core::SnapshotCell::from_pointee(Vec::new())),
        ledger: Arc::default(),
        notify: super::notify::NotifySender::queue_only(),
        catalog_serials: Arc::new(catalog_serials),
        parked_refresh: Arc::default(),
    }
}

/// Zone state started from `cfg`, whose NOTIFY queue sends nothing.
pub(super) fn started(cfg: &Config) -> ZoneState {
    let zones = serving(Default::default(), CatalogSerials::beside(None));
    applied(&zones, cfg).unwrap();
    zones
}

/// Serves `cfg` as a config apply does, reading the sources that do not run yet.
pub(super) fn applied(zones: &ZoneState, cfg: &Config) -> Result<(), String> {
    let running = zones.ledger.lock_recover().running();
    built_from(zones, cfg, &read_sources(cfg, &running)?)
}

/// Serves `cfg` with `sources` as they were read.
pub(super) fn built_from(
    zones: &ZoneState,
    cfg: &Config,
    sources: &[SourceRead],
) -> Result<(), String> {
    let settings = build_authority_settings(cfg)?;
    let signers = Arc::new(settings.zone_signers.clone());
    let mut ledger = zones.ledger.lock_recover();
    zones.rebuild(&mut ledger, cfg, &settings.tsig_keys, signers, sources)
}

/// The catalog at `origin` as it is served beside the other zones of `store`.
pub(super) fn catalog_zone(
    store: &onetdns_authority::ZoneStore,
    origin: &onetdns_proto::Name,
    serials: &CatalogSerials,
    now: u64,
) -> Option<onetdns_authority::Zone> {
    let (zone, issued) = super::catalog::build_catalog(store, origin, serials, now)?;
    serials.record(issued, origin, store);
    Some(zone)
}
