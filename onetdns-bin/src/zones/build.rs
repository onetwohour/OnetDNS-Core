//! Builds the zone store from the config: zone files, zone sources, saved secondary zones and the
//! catalog zone.

use onetdns_authority::source::SourceDigest;
use onetdns_config::Config;
use onetdns_core::unix_now;

use super::catalog::{build_catalog_zone, catalog_serial};
use super::sources::{zone_source_specs, ZoneSourceSpec};
use super::zonemd::{zonemd_ok, ZonemdPolicy};
use crate::secondary::load_secondary_cache;
use crate::tsig;
use crate::zone_signing::{sign_authority_zone, ZoneSigningCtx};

pub(crate) struct ZoneBuild {
    pub(crate) store: onetdns_authority::ZoneStore,
    /// For [`ZoneState::reconcile_watchers`], so a new watcher continues from this read instead of
    /// reading again.
    pub(crate) sources: Vec<ZoneSourceSpec>,
}

/// `current` is the running store: a source that cannot be read keeps the zones it gave there.
pub(crate) fn build_zone_store(
    cfg: &Config,
    tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
    zone_signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    current: Option<&onetdns_authority::ZoneStore>,
) -> Result<ZoneBuild, String> {
    let mut store = onetdns_authority::ZoneStore::new();
    for z in &cfg.zones {
        let path = z
            .file
            .as_ref()
            .ok_or_else(|| format!("DNS zone '{}' has no file setting", z.origin))?;
        let text = onetdns_authority::source::read_zone_text(path).map_err(|error| {
            format!("Could not read DNS zone file '{}': {error}", path.display())
        })?;
        let origin = if z.origin.is_empty() { "." } else { &z.origin };
        let zone = onetdns_authority::parse_zone(&text, origin).map_err(|error| {
            format!(
                "Could not parse DNS zone file '{}': {error}",
                path.display()
            )
        })?;
        let zone = if z.dnssec_sign {
            let signer = zone_signers
                .iter()
                .find(|(signer_origin, _)| signer_origin.eq_ignore_case(zone.origin()))
                .map(|(_, signer)| signer)
                .ok_or_else(|| {
                    format!(
                        "Could not prepare the signing keys for DNS zone '{}'",
                        z.origin
                    )
                })?;
            sign_authority_zone(zone, signer)
                .ok_or_else(|| format!("Could not sign DNS zone '{}'", z.origin))?
        } else {
            zone
        };
        if !zonemd_ok(&zone, ZonemdPolicy::of(cfg)) {
            return Err(format!(
                "ZONEMD verification failed for DNS zone '{}'",
                z.origin
            ));
        }
        onetdns_core::info!(event = "authority.zones_loaded_config", origin = %zone.origin().to_ascii_lower(), "Loaded authoritative DNS zone from the configuration file");
        // Signing builds a new zone, so the source digest is attached after it.
        store.add(zone.with_source_digest(SourceDigest::of(text.as_bytes())));
    }

    let zonemd = ZonemdPolicy::of(cfg);
    let mut sources = zone_source_specs(cfg);
    for spec in &mut sources {
        let Some(source) = &spec.source else {
            continue;
        };
        let read_at = std::time::SystemTime::now();
        match source.load() {
            Ok(read) => {
                spec.read_at = Some(read_at);
                for zone in read.zones().iter().filter(|zone| zonemd_ok(zone, zonemd)) {
                    onetdns_core::info!(event = "authority.zones_loaded_source", origin = %zone.origin().to_ascii_lower(), source = %source.describe(), "Loaded authoritative DNS zone");
                    store.add(zone.clone().with_source_name(spec.name.clone()));
                }
            }
            Err(error) => {
                onetdns_core::error!(event = "authority.source_read_failed", source = %source.describe(), %error, "Could not read DNS zones; keeping the zones this source gave before and retrying");
                let kept = current
                    .into_iter()
                    .flat_map(|current| current.zones())
                    .filter(|zone| zone.source_name() == Some(&*spec.name));
                for zone in kept.filter(|zone| zonemd_ok(zone, zonemd)) {
                    store.add(zone.clone());
                }
            }
        }
    }

    for s in &cfg.secondary {
        let Some(primary) = s.primary else {
            onetdns_core::warn!(event = "authority.secondary_no_primary", origin = %s.origin, "Skipped a secondary zone that has no primary server");
            continue;
        };
        let origin = match onetdns_proto::Name::from_str(&s.origin) {
            Ok(n) => n,
            Err(_) => {
                onetdns_core::error!(event = "authority.secondary_name_invalid", origin = %s.origin, "Invalid secondary DNS zone name");
                continue;
            }
        };
        let key = tsig::find(tsig_keys, s.tsig_key.as_deref());
        if s.tsig_key.is_some() && key.is_none() {
            onetdns_core::error!(event = "authority.secondary_tsig_missing", origin = %s.origin, "Skipped a secondary zone whose TSIG key was not found");
            continue;
        }
        if let Some(zone) = load_secondary_cache(s, cfg, &origin) {
            onetdns_core::info!(event = "authority.secondary_cache_path_missing", origin = %s.origin, file = %s.file.as_ref().expect("The secondary DNS zone cache path must be set").display(), "Restored saved secondary DNS zone and scheduled its refresh");
            store.add(zone);
            continue;
        }
        onetdns_core::info!(event = "authority.secondary_initial_transfer_scheduled", origin = %s.origin, %primary, "Scheduled the first transfer of secondary DNS zone in the background");
    }

    if let Some(cat) = &cfg.catalog_serve {
        match onetdns_proto::Name::from_str(cat) {
            Ok(cat_origin) => {
                let cat_lc = cat_origin.to_ascii_lower();
                let members: Vec<String> = store
                    .zones()
                    .iter()
                    .map(|z| z.origin().to_ascii_lower())
                    .filter(|o| o != &cat_lc)
                    .collect();
                match build_catalog_zone(&cat_origin, &members, catalog_serial(unix_now())) {
                    Ok(z) => {
                        onetdns_core::info!(event = "authority.catalog_published", catalog = %cat, members = members.len(), "Published catalog DNS zone");
                        store.add(z);
                    }
                    Err(e) => {
                        onetdns_core::error!(event = "authority.catalog_build_failed", catalog = %cat, error = %e, "Could not build the catalog DNS zone")
                    }
                }
            }
            Err(_) => {
                onetdns_core::error!(event = "authority.catalog_name_invalid", catalog = %cat, "Invalid catalog zone name")
            }
        }
    }
    Ok(ZoneBuild { store, sources })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::zones::testing::tiny_zone;

    #[test]
    fn configured_authority_zone_cannot_disappear_silently() {
        let mut config = Config::default();
        config.zones.push(onetdns_config::ZoneConfig {
            origin: "example.test".to_string(),
            ..Default::default()
        });
        assert!(build_zone_store(&config, &[], &[], None).is_err());

        config.zones[0].file = Some(std::env::temp_dir().join(format!(
            "onetdns-missing-zone-{}-{}.zone",
            std::process::id(),
            line!()
        )));
        assert!(build_zone_store(&config, &[], &[], None).is_err());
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
        let store = build_zone_store(&config, &[], &[], None).unwrap().store;
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(store.zones().is_empty());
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
        let mut running = onetdns_authority::ZoneStore::new();
        running.add(tiny_zone("kept.test", 1).with_source_name(source_name));
        running.add(tiny_zone("dropped.test", 1).with_source_name(Arc::from("dir:removed")));
        let build = build_zone_store(&config, &[], &[], Some(&running)).unwrap();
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
}
