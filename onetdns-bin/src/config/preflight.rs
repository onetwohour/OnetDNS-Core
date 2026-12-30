//! Checks a parsed config against this machine before it is used: the files it names, the
//! addresses it must resolve and the servers it must reach.

use onetdns_config::Config;

use crate::cache::redis::RedisServer;
use crate::edge::edge_service_preflight;
use crate::native::config::build_policy_engine;
use crate::resolver::read_anchor_file;
use crate::resolver::upstream::ensure_resolution_sources_not_self;
use crate::tls_material;
use crate::tls_material::load_client_ca;
use crate::zones::check_sources;

/// Catches configs that parse but would fail at startup: anchor files, policy modules, zone
/// source addresses and blocked service names must be read or resolved to know. Shared by the
/// config check command and control API validation. Returns the first reason.
pub(crate) fn runtime_preflight(cfg: &Config) -> Result<(), String> {
    ensure_resolution_sources_not_self(cfg)?;
    // Without validation the file is never opened; checking says so.
    let anchors = cfg.dnssec_anchor_file.as_deref();
    if let Some(path) = anchors.filter(|_| cfg.dnssec_validation_active()) {
        read_anchor_file(path).map_err(|error| error.to_string())?;
    }
    build_policy_engine(cfg)?;
    check_sources(cfg)?;
    if let Some(host) = &cfg.cachedb_redis_host {
        RedisServer::new(host.clone(), cfg.cachedb_redis_port, cfg.bootstrap.clone())?;
        if let Some(ca) = cfg.cachedb_redis_tls_ca.as_deref() {
            tls_material::cachedb_redis_roots(Some(ca))?;
        }
    }
    edge_service_preflight(cfg)?;
    if let Some(path) = &cfg.tls_client_ca {
        load_client_ca(path)?;
    }
    // The self-signed certificate is made at startup, so only a configured one can be missing.
    if cfg.tls_enabled() && cfg.tls_self_signed_host.is_none() {
        tls_material::native_tls_material(cfg, None)?;
    }
    let services = cfg.blocked_services.iter().chain(
        cfg.clients
            .iter()
            .flat_map(|client| client.blocked_services.iter()),
    );
    for service in services {
        if onetdns_filter::services::current().get(service).is_none() {
            return Err(format!("Unknown blocked service: {service}"));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/config/preflight.rs"]
mod tests;
