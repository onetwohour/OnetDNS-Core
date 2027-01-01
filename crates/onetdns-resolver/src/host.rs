use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_config::{BackendKind, Config};
use onetdns_core::flight::{FlightTable, Joined};
use onetdns_core::poll::Poller;
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::MutexExt;
use onetdns_proto::{Message, Name, RData, RecordType};

use super::chain::{Backend, Cached, Recursive};
use super::recursion::{new_recursor, recursor_roots};
use super::upstream;
use crate::alone::Alone;
use crate::net::{Cx, LaneNet};
use crate::trace::Trace;

pub fn blocklist_host_resolver(cfg: &Config) -> onetdns_http::HostResolver {
    let source = match cfg.backend {
        BackendKind::Forward => "The upstream DNS servers",
        BackendKind::Recurse => "The built-in recursive resolver",
        BackendKind::Split => "Split resolution",
    };
    let backend = configured_backend(cfg).map(HostLookup::through);
    cached_host_resolver(cfg.max_ttl, move |host, timeout| {
        let backend = backend
            .as_ref()
            .map_err(|error| format!("Cannot look up {host}: {error}"))?;
        backend.addresses(host, source, timeout)
    })
}

/// Asking the upstream under check would connect to it again.
pub fn revocation_host_resolver(cfg: &Config) -> onetdns_http::HostResolver {
    let servers = revocation_dns_servers(cfg);
    let recursion = HostLookup::through(Backend::Recurse(recursive_backend(cfg)));
    cached_host_resolver(cfg.max_ttl, move |host, timeout| {
        if servers.is_empty() {
            return recursion.addresses(host, "The built-in recursive resolver", timeout);
        }
        resolve_via_servers(host, &servers, timeout)
    })
}

pub fn bootstrap_host_resolver(cfg: &Config) -> onetdns_http::HostResolver {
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

fn configured_backend(cfg: &Config) -> Result<Backend, String> {
    let forward = || {
        let forwarder = super::upstream::build_forward_backend(cfg, None)?;
        Ok::<_, String>(crate::backend::ForwardSlot::new(forwarder))
    };
    Ok(match cfg.backend {
        BackendKind::Forward => Backend::Forward(forward()?),
        BackendKind::Recurse => Backend::Recurse(recursive_backend(cfg)),
        BackendKind::Split => Backend::Split {
            routes: super::layers::SplitRoutes::new(
                cfg.split_default.into(),
                &cfg.split_recurse,
                &cfg.split_forward,
            )?,
            forward: forward()?,
            recurse: recursive_backend(cfg),
        },
    })
}

fn recursive_backend(cfg: &Config) -> Recursive {
    let timeout = Duration::from_secs(cfg.query_timeout_secs);
    let recursion = crate::backend::Recursion {
        recursor: new_recursor(recursor_roots(cfg), timeout)
            .with_recursive_cache_ttl_max(cfg.max_ttl),
        ns_rpz: None,
        block_ttl: Arc::default(),
        local_ttl: Arc::default(),
    };
    Arc::new(recursion).into()
}

/// RFC 8305's Resolution Delay.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

struct HostLookup {
    resolver: Arc<Cached>,
    blocking: Arc<Pool<Closures>>,
}

impl HostLookup {
    fn through(backend: Backend) -> Self {
        Self {
            resolver: Arc::new(backend.into()),
            blocking: Pool::new("host-lookup", Closures, usize::MAX),
        }
    }

    fn addresses(
        &self,
        host: &str,
        source: &str,
        timeout: Duration,
    ) -> Result<(Vec<IpAddr>, u32), String> {
        let name =
            Name::from_str(host).map_err(|_| format!("Invalid host name in the URL: {host}"))?;
        let poller = Poller::new().map_err(|error| format!("Cannot look up {host}: {error}"))?;
        let net = Rc::new(LaneNet::new(&poller, &self.blocking));
        let cx = Cx {
            net: &net,
            trace: &Trace::default(),
        };
        let queries =
            [RecordType::A, RecordType::AAAA].map(|qtype| Message::query(0, name.clone(), qtype));
        let mut lookups = Alone::new(&net);
        for query in &queries {
            lookups.ask(self.resolver.resolve(&cx, query));
        }
        // `Duration::MAX` overflows to no deadline: the backend's timeout ends each lookup.
        let mut wait_until = Instant::now().checked_add(timeout);
        let mut addresses = Vec::new();
        let mut ttl: Option<u32> = None;
        let mut timed_out = false;
        for _ in &queries {
            if !addresses.is_empty() {
                let delay = Instant::now() + RESOLUTION_DELAY;
                wait_until = Some(wait_until.map_or(delay, |until| until.min(delay)));
            }
            let Some(outcome) = lookups.next(wait_until) else {
                timed_out = true;
                break;
            };
            let Some(response) = outcome.into_response() else {
                continue;
            };
            // The aliases count too: a changed alias leads elsewhere.
            for answer in response.answers {
                ttl = Some(ttl.map_or(answer.ttl, |current| current.min(answer.ttl)));
                let address = match answer.rdata {
                    RData::A(ip) => IpAddr::V4(ip),
                    RData::Aaaa(ip) => IpAddr::V6(ip),
                    _ => continue,
                };
                addresses.push(address);
            }
        }
        addresses.sort();
        addresses.dedup();
        if addresses.is_empty() {
            return Err(if timed_out {
                format!("{source} did not answer in time: {host}")
            } else {
                format!("{source} could not resolve the host name: {host}")
            });
        }
        Ok((addresses, ttl.unwrap_or(0)))
    }
}

type HostAnswer = Result<Vec<IpAddr>, String>;
type HostEntry = (onetdns_core::Uptime, Duration, HostAnswer);

fn remember(cache: &mut HashMap<String, HostEntry>, host: String, entry: HostEntry) {
    cache.retain(|_, (stored_at, ttl, _)| stored_at.elapsed() < *ttl);
    cache.insert(host, entry);
}

struct HostCache {
    known: Mutex<HashMap<String, HostEntry>>,
    asked: FlightTable<String, HostAnswer>,
    max_ttl: u32,
    waiting: Arc<Pool<Closures>>,
}

impl HostCache {
    fn new(max_ttl: u32) -> Self {
        Self {
            known: Mutex::default(),
            asked: FlightTable::new(|| Err("The host lookup ended without an answer".into())),
            max_ttl,
            waiting: Pool::new("host-lookup", Closures, usize::MAX),
        }
    }

    fn addresses(
        &self,
        host: &str,
        timeout: Duration,
        lookup: impl FnOnce(&str, Duration) -> Result<(Vec<IpAddr>, u32), String>,
    ) -> HostAnswer {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let now = Instant::now();
        let asked = match self.asked.join(self.asked.hashed(key.clone()), now) {
            Joined::Leader(asked) => asked,
            Joined::Follower(asked) => {
                let until = now.checked_add(timeout);
                let landed = crate::alone::alone(&self.waiting, async |net| {
                    net.land_by(&asked, until).await
                });
                let late = || Err(format!("The host lookup did not end in time: {host}"));
                return landed.ok().flatten().unwrap_or_else(late);
            }
        };
        let answer = self.answer(key, host, timeout, lookup);
        asked.finish(&answer);
        answer
    }

    fn answer(
        &self,
        key: String,
        host: &str,
        timeout: Duration,
        lookup: impl FnOnce(&str, Duration) -> Result<(Vec<IpAddr>, u32), String>,
    ) -> HostAnswer {
        let known = self.known.lock_recover().get(&key).cloned();
        let failed_for = match known {
            Some((stored_at, ttl, answer)) if stored_at.elapsed() < ttl => return answer,
            Some((_, ttl, Err(_))) => Some(ttl),
            _ => None,
        };
        let (ttl, answer) = match lookup(host, timeout) {
            Ok((addresses, ttl)) => {
                let ttl = Duration::from_secs(ttl.min(self.max_ttl).into());
                (ttl, Ok(addresses))
            }
            Err(error) => (crate::cache::failure_ttl(failed_for), Err(error)),
        };
        if !ttl.is_zero() {
            let entry = (onetdns_core::Uptime::now(), ttl, answer.clone());
            remember(&mut self.known.lock_recover(), key, entry);
        }
        answer
    }
}

fn cached_host_resolver(
    max_ttl: u32,
    lookup: impl Fn(&str, Duration) -> Result<(Vec<IpAddr>, u32), String> + Send + Sync + 'static,
) -> onetdns_http::HostResolver {
    let cache = HostCache::new(max_ttl);
    Arc::new(move |host: &str, timeout: Duration| cache.addresses(host, timeout, &lookup))
}

#[cfg(test)]
#[path = "../tests/unit/host.rs"]
mod tests;
