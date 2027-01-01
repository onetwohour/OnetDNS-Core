use std::sync::Arc;

use onetdns_config::Config;
use onetdns_core::MutexExt;

use super::signing::ZoneSigners;
use super::{read_sources, AuthoritySettings, CatalogSerials, SourceRead, ZoneState};

pub fn tiny_zone_text(origin: &str, serial: u32) -> String {
    format!("$ORIGIN {origin}.\n@ IN SOA ns admin {serial} 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n")
}

pub fn tiny_zone(origin: &str, serial: u32) -> onetdns_authority::Zone {
    onetdns_authority::parse_zone(&tiny_zone_text(origin, serial), origin).unwrap()
}

pub fn master_text(zone: &onetdns_authority::Zone) -> String {
    let mut text = Vec::new();
    zone.write_master_file(false, &mut text).unwrap();
    String::from_utf8(text).unwrap()
}

pub fn kept_in(zone: onetdns_authority::Zone, file: &std::path::Path) -> onetdns_authority::Zone {
    let origin = zone.origin().to_ascii_lower();
    zone.with_home(onetdns_authority::source::ZoneHome {
        source: None,
        file: Some(file.into()),
        origin: Some(origin.into()),
    })
}

pub fn serving(store: onetdns_authority::ZoneStore, catalog_serials: CatalogSerials) -> ZoneState {
    ZoneState {
        store: Arc::new(onetdns_core::SnapshotCell::from_pointee(store)),
        notify: super::notify::NotifySender::queue_only(),
        catalog_serials: Arc::new(catalog_serials),
        ..ZoneState::default()
    }
}

pub fn signed_with(zones: &ZoneState, signers: Arc<ZoneSigners>) {
    zones.settings.update(|current| AuthoritySettings {
        zone_signers: signers,
        ..current.clone()
    });
}

pub fn unresolved(_: &Config) -> onetdns_http::HostResolver {
    Arc::new(|host, _| Err(format!("{host} is not looked up here")))
}

pub fn started(cfg: &Config) -> ZoneState {
    let zones = serving(Default::default(), CatalogSerials::beside(None));
    applied(&zones, cfg).unwrap();
    zones
}

pub fn applied(zones: &ZoneState, cfg: &Config) -> Result<(), String> {
    let running = zones.ledger.lock_recover().running();
    built_from(
        zones,
        cfg,
        &read_sources(cfg, &running, &zones.shutdown, unresolved)?,
    )
}

pub fn built_from(zones: &ZoneState, cfg: &Config, sources: &[SourceRead]) -> Result<(), String> {
    let settings = AuthoritySettings::new(cfg)?;
    let mut ledger = zones.ledger.lock_recover();
    zones.rebuild(&mut ledger, cfg, settings, sources)
}

pub fn catalog_zone(
    store: &onetdns_authority::ZoneStore,
    origin: &onetdns_proto::Name,
    serials: &CatalogSerials,
    now: u64,
) -> Option<onetdns_authority::Zone> {
    let (zone, issued) = super::catalog::build_catalog(store, origin, serials, now)?;
    serials.record(issued, origin, store);
    Some(zone)
}
