//! Host name lookups for the server's own HTTP requests, made apart from the resolver that answers
//! clients and without its filters.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::{BackendKind, Config, SplitTarget};
use onetdns_core::MutexExt;

use super::recursion::{new_recursor, recursor_roots};
use super::upstream;
use crate::native;

/// Resolves the host names in the server's own HTTP requests (blocklists, update checks, ACME,
/// cluster peers, relay targets while `bootstrap` is empty) the way the server resolves
/// queries, without its filters: through the upstreams when forwarding, from the root when
/// recursing, by name when split.
pub(crate) fn blocklist_host_resolver(cfg: &Config) -> onetdns_http::HostResolver {
    let source = match cfg.backend {
        BackendKind::Forward => "The upstream DNS servers",
        BackendKind::Recurse => "The built-in recursive resolver",
        BackendKind::Split => "Split resolution",
    };
    let backend = configured_backend(cfg);
    cached_host_resolver(cfg.max_ttl, move |host, timeout| {
        let backend = backend
            .as_ref()
            .map_err(|error| format!("Cannot look up {host}: {error}"))?;
        resolve_host_addresses(backend, host, source, timeout)
    })
}

/// Resolves the OCSP and CRL hosts in upstream certificates. The check is part of connecting
/// to an upstream, so these names go to `bootstrap`, else the plain `upstreams`, else recursion;
/// asking the upstream under check would connect to it again.
pub(crate) fn revocation_host_resolver(cfg: &Config) -> onetdns_http::HostResolver {
    let servers = revocation_dns_servers(cfg);
    let recursion = recursive_backend(cfg);
    cached_host_resolver(cfg.max_ttl, move |host, timeout| {
        if servers.is_empty() {
            return resolve_host_addresses(
                &recursion,
                host,
                "The built-in recursive resolver",
                timeout,
            );
        }
        resolve_via_servers(host, &servers, timeout)
    })
}

/// Resolves through `bootstrap` alone, for a server the operator named there to reach.
pub(crate) fn bootstrap_host_resolver(cfg: &Config) -> onetdns_http::HostResolver {
    let servers = cfg.bootstrap.clone();
    cached_host_resolver(cfg.max_ttl, move |host, timeout| {
        resolve_via_servers(host, &servers, timeout)
    })
}

fn resolve_via_servers(
    host: &str,
    servers: &[IpAddr],
    timeout: Duration,
) -> Result<(Vec<IpAddr>, u32), String> {
    onetdns_forward::resolve_via_bootstrap(host, servers, timeout)
        .map(|(ip, ttl)| (vec![ip], ttl))
        .ok_or_else(|| format!("The bootstrap DNS servers could not resolve the address: {host}"))
}

/// Never this machine: the server may not be serving yet.
fn revocation_dns_servers(cfg: &Config) -> Vec<IpAddr> {
    let mut addresses = if cfg.bootstrap.is_empty() {
        cfg.upstreams.clone()
    } else {
        cfg.bootstrap.clone()
    };
    addresses.retain(|address| {
        !upstream::is_local_ip(*address) && !address.is_unspecified() && !address.is_multicast()
    });
    addresses.sort();
    addresses.dedup();
    addresses
}

/// The configured backend, built apart from the one answering queries.
fn configured_backend(cfg: &Config) -> Result<Arc<dyn native::Resolver>, String> {
    let forward = || {
        super::upstream::build_forward_backend(cfg, None).map(|(forwarder, _stats)| {
            Arc::new(native::NativeBackend::Forward(forwarder)) as Arc<dyn native::Resolver>
        })
    };
    let backend: Arc<dyn native::Resolver> = match cfg.backend {
        BackendKind::Forward => forward()?,
        BackendKind::Recurse => recursive_backend(cfg),
        BackendKind::Split => {
            let default = match cfg.split_default {
                SplitTarget::Forward => super::layers::Route::Forward,
                SplitTarget::Recurse => super::layers::Route::Recurse,
            };
            Arc::new(super::layers::SplitResolver::new(
                forward()?,
                recursive_backend(cfg),
                default,
                &cfg.split_recurse,
                &cfg.split_forward,
            )?)
        }
    };
    Ok(backend)
}

fn recursive_backend(cfg: &Config) -> Arc<dyn native::Resolver> {
    let timeout = Duration::from_secs(cfg.query_timeout_secs);
    let recursion = native::Recursion {
        recursor: new_recursor(recursor_roots(cfg), timeout)
            .with_recursive_cache_ttl_max(cfg.max_ttl),
        ns_rpz: None,
        block_ttl: Arc::default(),
        local_ttl: Arc::default(),
    };
    Arc::new(native::NativeBackend::Recurse(Arc::new(recursion)))
}

/// How long addresses of one family wait for the other's: RFC 8305's Resolution Delay. Waiting the
/// whole timeout would leave the request no time to connect to the addresses at hand.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// Asks for A and AAAA at once and stops at `timeout`, which can be shorter than the backend's
/// own. A lookup still running then ends at the backend's timeout and its answer is dropped.
fn resolve_host_addresses(
    resolver: &Arc<dyn native::Resolver>,
    host: &str,
    source: &str,
    timeout: Duration,
) -> Result<(Vec<IpAddr>, u32), String> {
    let name = onetdns_proto::Name::from_str(host)
        .map_err(|_| format!("Invalid host name in the URL: {host}"))?;
    // `Duration::MAX` overflows to no deadline: the backend's own timeout ends each lookup.
    let mut wait_until = std::time::Instant::now().checked_add(timeout);
    let qtypes = [
        onetdns_proto::RecordType::A,
        onetdns_proto::RecordType::AAAA,
    ];
    let (sender, responses) = std::sync::mpsc::channel();
    for qtype in qtypes {
        let query = onetdns_proto::Message::query(0, name.clone(), qtype);
        let resolver = Arc::clone(resolver);
        let sender = sender.clone();
        std::thread::Builder::new()
            .name("host-lookup".into())
            .spawn(move || {
                let _ = sender.send(resolver.resolve(&query));
            })
            .map_err(|error| format!("Cannot look up {host}: {error}"))?;
    }
    drop(sender);
    let mut addresses = Vec::new();
    let mut ttl: Option<u32> = None;
    let mut timed_out = false;
    for _ in qtypes {
        if !addresses.is_empty() {
            let delay = std::time::Instant::now() + RESOLUTION_DELAY;
            wait_until = Some(wait_until.map_or(delay, |until| until.min(delay)));
        }
        let response = match wait_until {
            Some(until) => onetdns_core::tcp::time_left(until)
                .ok()
                .and_then(|left| responses.recv_timeout(left).ok()),
            None => responses.recv().ok(),
        };
        let Some(response) = response else {
            timed_out = true;
            break;
        };
        let Some(response) = response else {
            continue;
        };
        // The aliases leading to the addresses count too: a changed alias leads elsewhere.
        for answer in response.answers {
            ttl = Some(ttl.map_or(answer.ttl, |current| current.min(answer.ttl)));
            let address = match answer.rdata {
                onetdns_proto::RData::A(ip) => IpAddr::V4(ip),
                onetdns_proto::RData::Aaaa(ip) => IpAddr::V6(ip),
                _ => continue,
            };
            addresses.push(address);
        }
    }
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() && timed_out {
        return Err(format!("{source} did not answer in time: {host}"));
    }
    if addresses.is_empty() {
        return Err(format!("{source} could not resolve the host name: {host}"));
    }
    Ok((addresses, ttl.unwrap_or(0)))
}

/// When it was stored, how long it holds, and the lookup's result.
type HostEntry = (onetdns_core::Uptime, Duration, Result<Vec<IpAddr>, String>);

/// Only the server's own requests name hosts, so dropping what expired keeps the cache to the hosts
/// those requests named while their answers hold.
fn remember(cache: &mut HashMap<String, HostEntry>, host: String, entry: HostEntry) {
    cache.retain(|_, (stored_at, ttl, _)| stored_at.elapsed() < *ttl);
    cache.insert(host, entry);
}

/// Keeps an answer for its TTL, capped by `max_ttl`, and a failure as the response cache does.
fn cached_host_resolver(
    max_ttl: u32,
    lookup: impl Fn(&str, Duration) -> Result<(Vec<IpAddr>, u32), String> + Send + Sync + 'static,
) -> onetdns_http::HostResolver {
    let cache = Mutex::new(HashMap::<String, HostEntry>::new());
    Arc::new(move |host: &str, timeout: Duration| {
        let cache_key = host.trim_end_matches('.').to_ascii_lowercase();
        let cached = cache.lock_recover().get(&cache_key).cloned();
        let failed_for = match cached {
            Some((stored_at, ttl, result)) if stored_at.elapsed() < ttl => return result,
            Some((_, ttl, Err(_))) => Some(ttl),
            _ => None,
        };
        let (ttl, result) = match lookup(host, timeout) {
            Ok((addresses, authoritative_ttl)) => (
                Duration::from_secs(u64::from(authoritative_ttl.min(max_ttl))),
                Ok(addresses),
            ),
            Err(error) => (crate::cache::failure_ttl(failed_for), Err(error)),
        };
        if !ttl.is_zero() {
            remember(
                &mut cache.lock_recover(),
                cache_key,
                (onetdns_core::Uptime::now(), ttl, result.clone()),
            );
        }
        result
    })
}

#[cfg(test)]
#[path = "../../tests/unit/resolver/host.rs"]
mod tests;
