//! Checks a parsed config against this machine before it is used: the files it names, the
//! addresses it must resolve and the servers it must reach.

use onetdns_config::Config;

use crate::cache::redis::cachedb_redis_addr;
use crate::edge::edge_service_preflight;
use crate::native::config::build_policy_engine;
use crate::resolver::recursion::load_configured_trust_anchors;
use crate::resolver::upstream::ensure_resolution_sources_not_self;
use crate::tls_material;
use crate::tls_material::load_client_ca;
use crate::zones::check_sources;

/// Catches configs that parse but would fail at startup: anchor files, policy modules, zone
/// source addresses, shared cache addresses and blocked service names must be read or resolved
/// to know. Shared by the config check command and control API validation. Returns the first
/// reason.
pub(crate) fn runtime_preflight(cfg: &Config) -> Result<(), String> {
    ensure_resolution_sources_not_self(cfg)?;
    // Without validation the file is never opened; checking says so.
    let anchors = cfg.dnssec_anchor_file.as_deref();
    if let Some(path) = anchors.filter(|_| cfg.dnssec_validation_active()) {
        load_configured_trust_anchors(path).map_err(|error| error.to_string())?;
    }
    build_policy_engine(cfg)?;
    check_sources(cfg)?;
    if let Some(host) = &cfg.cachedb_redis_host {
        cachedb_redis_addr(host, cfg.cachedb_redis_port, &cfg.bootstrap)?;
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
mod tests {
    use super::*;

    #[test]
    fn preflight_refuses_plain_http_etcd_off_this_machine_or_with_credentials() {
        let etcd = |endpoint: &str, auth: bool| {
            let mut cfg = Config::default();
            cfg.zones_etcd = Some(endpoint.to_string());
            if auth {
                cfg.zones_etcd_user = Some("root".to_string());
                cfg.zones_etcd_password = Some("secret".into());
            }
            runtime_preflight(&cfg)
        };
        etcd("http://127.0.0.1:2379", false).unwrap();
        etcd("https://127.0.0.1:2379", true).unwrap();
        for (endpoint, auth) in [
            ("http://192.0.2.10:2379", false),
            ("http://127.0.0.1:2379", true),
        ] {
            let error = etcd(endpoint, auth).unwrap_err();
            assert!(error.starts_with("zones_etcd: "), "{error}");
        }
    }

    #[test]
    fn an_anchor_file_is_needed_only_while_validating() {
        let dir = onetdns_core::test_scratch::ScratchDir::new();
        let mut cfg = Config::default();
        cfg.dnssec = false;
        cfg.dnssec_anchor_file = Some(dir.join("moved.anchors"));
        runtime_preflight(&cfg).expect("쓰지 않는 앵커 파일이 없다고 거부했습니다");
        cfg.dnssec = true;
        assert!(runtime_preflight(&cfg).is_err());
    }
}
