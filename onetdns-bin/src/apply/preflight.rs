use onetdns_config::Config;
use onetdns_resolver::cache::redis::RedisServer;
use onetdns_resolver::host::bootstrap_host_resolver;
use onetdns_resolver::read_anchor_file;
use onetdns_resolver::upstream::ensure_resolution_sources_not_self;
use onetdns_server::config::build_policy_engine;
use onetdns_zones::check_sources;

use crate::edge::edge_service_preflight;
use crate::tls_material;

pub(crate) fn runtime_preflight(cfg: &Config) -> Result<(), String> {
    ensure_resolution_sources_not_self(cfg)?;
    // Without validation the file is never opened.
    let anchors = cfg.dnssec_anchor_file.as_deref();
    if let Some(path) = anchors.filter(|_| cfg.dnssec_validation_active()) {
        read_anchor_file(path).map_err(|error| error.to_string())?;
    }
    build_policy_engine(cfg)?;
    check_sources(cfg, bootstrap_host_resolver)?;
    if let Some(host) = &cfg.cachedb_redis_host {
        RedisServer::new(host.clone(), cfg.cachedb_redis_port, cfg.bootstrap.clone())?;
        if let Some(ca) = cfg.cachedb_redis_tls_ca.as_deref() {
            onetdns_resolver::cache::redis::trusted_roots(Some(ca))?;
        }
    }
    edge_service_preflight(cfg)?;
    tls_material::client_ca(cfg)?;
    // The self-signed certificate is made at startup, so it cannot be missing.
    if cfg.tls_enabled() && cfg.tls_self_signed_host.is_none() {
        tls_material::served_identity(cfg, None)?;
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
#[path = "../../tests/unit/apply/preflight.rs"]
mod tests;
