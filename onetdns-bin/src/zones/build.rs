//! Builds the zone store from the config: zone files, zone sources, saved secondary zones and the
//! catalog zone.

use onetdns_authority::source::SourceDigest;
use onetdns_config::Config;

use super::catalog::{catalog_zone, log_published, served_catalog, CatalogSerials};
use super::secondary::load_secondary_cache;
use super::signing::{sign_authority_zone, ZoneSigningCtx};
use super::sources::{zone_source_specs, ZoneSourceSpec};
use super::tsig::TsigKeys;
use super::zonemd::{zonemd_ok, ZonemdPolicy};

pub(crate) struct ZoneBuild {
    pub(crate) store: onetdns_authority::ZoneStore,
    /// For [`ZoneState::reconcile_watchers`], so a new watcher continues from this read instead of
    /// reading again.
    pub(crate) sources: Vec<ZoneSourceSpec>,
}

/// `current` is the running store: a source that cannot be read keeps the zones it gave there.
pub(crate) fn build_zone_store(
    cfg: &Config,
    tsig_keys: &TsigKeys,
    zone_signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    current: Option<&onetdns_authority::ZoneStore>,
    catalog_serials: &CatalogSerials,
) -> Result<ZoneBuild, String> {
    let zonemd = ZonemdPolicy::of(cfg);
    let mut zones = Vec::with_capacity(cfg.zones.len() + cfg.secondary.len());
    for zone in &cfg.zones {
        zones.push(configured_zone(zone, zone_signers, zonemd)?);
    }
    let mut sources = zone_source_specs(cfg);
    for spec in &mut sources {
        spec.load_into(&mut zones, zonemd, current);
    }
    for secondary in &cfg.secondary {
        if let Some(zone) = saved_secondary_zone(secondary, cfg, tsig_keys) {
            zones.push(zone);
        }
    }
    let mut store = onetdns_authority::ZoneStore::from_iter(zones);
    // The catalog lists every zone added above, so it comes last.
    if let Some(catalog) = served_catalog(cfg)
        .and_then(|origin| catalog_zone(&store, &origin, catalog_serials, onetdns_core::unix_now()))
    {
        log_published(&store, &catalog);
        store = store.with_changes(&[], vec![catalog]);
    }
    Ok(ZoneBuild { store, sources })
}

/// A zone file the config names, signed when the config asks for it. Unlike a zone source, a file
/// that cannot be loaded fails the build, so a configured zone never disappears silently.
fn configured_zone(
    config: &onetdns_config::ZoneConfig,
    zone_signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    zonemd: ZonemdPolicy,
) -> Result<onetdns_authority::Zone, String> {
    let path = config
        .file
        .as_ref()
        .ok_or_else(|| format!("DNS zone '{}' has no file setting", config.origin))?;
    let text = onetdns_authority::source::read_zone_text(path)
        .map_err(|error| format!("Could not read DNS zone file '{}': {error}", path.display()))?;
    let origin = if config.origin.is_empty() {
        "."
    } else {
        &config.origin
    };
    let zone = onetdns_authority::parse_zone(&text, origin).map_err(|error| {
        format!(
            "Could not parse DNS zone file '{}': {error}",
            path.display()
        )
    })?;
    let zone = if config.dnssec_sign {
        let signer = zone_signers
            .iter()
            .find(|(signer_origin, _)| signer_origin.eq_ignore_case(zone.origin()))
            .map(|(_, signer)| signer)
            .ok_or_else(|| {
                format!(
                    "Could not prepare the signing keys for DNS zone '{}'",
                    config.origin
                )
            })?;
        sign_authority_zone(zone, signer)
            .ok_or_else(|| format!("Could not sign DNS zone '{}'", config.origin))?
    } else {
        zone
    };
    if !zonemd_ok(&zone, zonemd) {
        return Err(format!(
            "ZONEMD verification failed for DNS zone '{}'",
            config.origin
        ));
    }
    onetdns_core::info!(event = "authority.zones_loaded_config", origin = %zone.origin().to_ascii_lower(), "Loaded authoritative DNS zone from the configuration file");
    // Signing builds a new zone, so the source digest is attached after it.
    Ok(zone.with_source_digest(SourceDigest::of(text.as_bytes())))
}

/// The saved copy of a secondary zone, served until its refresh replaces it. None when no usable
/// copy is saved, or when a setting rules the zone out.
fn saved_secondary_zone(
    secondary: &onetdns_config::SecondaryZone,
    cfg: &Config,
    tsig_keys: &TsigKeys,
) -> Option<onetdns_authority::Zone> {
    let Some(primary) = secondary.primary else {
        onetdns_core::warn!(event = "authority.secondary_no_primary", origin = %secondary.origin, "Skipped a secondary zone that has no primary server");
        return None;
    };
    let Ok(origin) = onetdns_proto::Name::from_str(&secondary.origin) else {
        onetdns_core::error!(event = "authority.secondary_name_invalid", origin = %secondary.origin, "Invalid secondary DNS zone name");
        return None;
    };
    let key = tsig_keys.find(secondary.tsig_key.as_deref());
    if secondary.tsig_key.is_some() && key.is_none() {
        onetdns_core::error!(event = "authority.secondary_tsig_missing", origin = %secondary.origin, "Skipped a secondary zone whose TSIG key was not found");
        return None;
    }
    let saved = load_secondary_cache(secondary, cfg, &origin);
    if let (Some(zone), Some(file)) = (saved, &secondary.file) {
        onetdns_core::info!(event = "authority.secondary_cache_restored", origin = %secondary.origin, file = %file.display(), "Restored saved secondary DNS zone and scheduled its refresh");
        return Some(zone);
    }
    onetdns_core::info!(event = "authority.secondary_initial_transfer_scheduled", origin = %secondary.origin, %primary, "Scheduled the first transfer of secondary DNS zone in the background");
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::zones::testing::{tiny_zone, tiny_zone_text};

    #[test]
    fn configured_authority_zone_cannot_disappear_silently() {
        let mut config = Config::default();
        config.zones.push(onetdns_config::ZoneConfig {
            origin: "example.test".to_string(),
            ..Default::default()
        });
        let serials = CatalogSerials::beside(None);
        assert!(build_zone_store(&config, &Default::default(), &[], None, &serials).is_err());

        config.zones[0].file = Some(std::env::temp_dir().join(format!(
            "onetdns-missing-zone-{}-{}.zone",
            std::process::id(),
            line!()
        )));
        assert!(build_zone_store(&config, &Default::default(), &[], None, &serials).is_err());
    }

    #[test]
    fn missing_secondary_cache_never_blocks_service_startup_on_network() {
        let primary = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        primary
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let address = primary.local_addr().unwrap();
        let mut config = Config::default();
        config.secondary.push(onetdns_config::SecondaryZone {
            origin: "startup-secondary.test".to_string(),
            file: None,
            primary: Some(address.ip()),
            primary_port: Some(address.port()),
            tsig_key: None,
        });

        let started = std::time::Instant::now();
        let store = build_zone_store(
            &config,
            &Default::default(),
            &[],
            None,
            &CatalogSerials::beside(None),
        )
        .unwrap()
        .store;
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(store.is_empty());
        let mut wire = [0u8; 512];
        let error = primary.recv_from(&mut wire).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
    }

    #[test]
    /// A rebuild that cannot read a source keeps what that source gave the running store, and its
    /// watcher reads again at the first check.
    fn a_store_build_keeps_the_zones_of_a_source_it_cannot_read() {
        let config = Config {
            zones_db: Some(
                std::env::temp_dir()
                    .join(format!("onetdns-missing-zones-{}.db", std::process::id())),
            ),
            ..Config::default()
        };
        let source_name = zone_source_specs(&config).remove(0).name;
        let running = onetdns_authority::ZoneStore::from_iter([
            tiny_zone("kept.test", 1).with_source_name(source_name),
            tiny_zone("dropped.test", 1).with_source_name(Arc::from("dir:removed")),
        ]);
        let build = build_zone_store(
            &config,
            &Default::default(),
            &[],
            Some(&running),
            &CatalogSerials::beside(None),
        )
        .unwrap();
        let name = |origin: &str| onetdns_proto::Name::from_str(origin).unwrap();
        assert!(
            build.store.zone_exact(&name("kept.test")).is_some(),
            "읽지 못한 원본의 영역을 버렸다"
        );
        assert!(
            build.store.zone_exact(&name("dropped.test")).is_none(),
            "설정에서 빠진 원본의 영역을 남겼다"
        );
        assert!(build.sources[0].read_at.is_none());
    }

    #[test]
    fn a_store_build_publishes_a_catalog_of_the_zones_it_holds() {
        let dir =
            std::env::temp_dir().join(format!("onetdns-catalog-build-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for origin in ["a.test", "b.test"] {
            std::fs::write(
                dir.join(format!("{origin}.zone")),
                tiny_zone_text(origin, 1),
            )
            .unwrap();
        }
        let config = Config {
            zones_dir: Some(dir.clone()),
            catalog_serve: Some("catalog.test".to_string()),
            ..Config::default()
        };
        let build = build_zone_store(
            &config,
            &Default::default(),
            &[],
            None,
            &CatalogSerials::beside(None),
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let catalog = build
            .store
            .zone_exact(&onetdns_proto::Name::from_str("catalog.test").unwrap())
            .expect("내보내는 카탈로그가 저장소에 없다");
        let mut members: Vec<String> =
            super::super::catalog::catalog_members(&catalog.axfr_records(), catalog.origin())
                .unwrap()
                .iter()
                .map(|member| member.to_ascii_lower())
                .collect();
        members.sort();
        assert_eq!(members, ["a.test", "b.test"]);
    }
}
