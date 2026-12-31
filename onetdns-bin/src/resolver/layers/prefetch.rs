use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::signal::{self, Signal};
use onetdns_core::{BoundedMap, Sharded, Uptime};
use onetdns_proto::{Message, ResponseCode};

use super::outcome_to_option;
use crate::cache::{CacheHandle, FlightKey, NormalizedRequestKey};
use crate::native::{ResolveOutcome, Resolver};

fn refresh_at_pct(now: Uptime, ttl: u32, pct: u32) -> Uptime {
    now + Duration::from_secs((u64::from(ttl) * u64::from(pct) / 100).max(1))
}

/// The cache rounds elapsed time down to whole seconds.
const SAME_ANSWER_DRIFT: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct PrefetchEntry {
    refresh_at: Uptime,
    expires_at: Uptime,
    hits: u32,
    request: Message,
}

impl PrefetchEntry {
    fn new(now: Uptime, ttl: u32, pct: u32, request: Message) -> Self {
        PrefetchEntry {
            refresh_at: refresh_at_pct(now, ttl, pct),
            expires_at: now + Duration::from_secs(u64::from(ttl)),
            hits: 1,
            request,
        }
    }

    fn schedule(&mut self, now: Uptime, ttl: u32, pct: u32) {
        self.refresh_at = refresh_at_pct(now, ttl, pct);
        self.expires_at = now + Duration::from_secs(u64::from(ttl));
    }

    fn same_answer(&self, now: Uptime, ttl: u32) -> bool {
        let expires_at = now + Duration::from_secs(u64::from(ttl));
        let drift = expires_at
            .saturating_duration_since(self.expires_at)
            .max(self.expires_at.saturating_duration_since(expires_at));
        drift < SAME_ANSWER_DRIFT
    }
}

type Tracked = Sharded<BoundedMap<FlightKey, PrefetchEntry>>;

/// Refreshing every due name at once would spike the load.
const MAX_PREFETCH_REFRESH_BATCH: usize = 64;

pub struct PrefetchLayer {
    inner: Arc<dyn Resolver>,
    cache: CacheHandle,
    /// Names asked once go first when full.
    tracked: Arc<Tracked>,
    ttl_pct: u32,
    stop: Arc<Signal>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl PrefetchLayer {
    pub fn with_policy(
        inner: Arc<dyn Resolver>,
        cache: CacheHandle,
        tick: Duration,
        cap: usize,
        min_hits: u32,
        ttl_pct: u32,
        shutdown: Arc<Signal>,
    ) -> Self {
        let tracked = Arc::new(Tracked::maps(cap));
        let stop = Arc::<Signal>::default();
        let worker = std::thread::Builder::new()
            .name("onetdns-prefetch".into())
            .spawn({
                let (inner, cache) = (inner.clone(), cache.clone());
                let (tracked, stop) = (tracked.clone(), stop.clone());
                move || loop {
                    if signal::sleep(tick, &[&shutdown, &stop]) {
                        break;
                    }
                    refresh_due(&tracked, &*inner, &cache, ttl_pct, min_hits, &stop);
                }
            });
        let worker = worker
            .inspect_err(|error| {
                onetdns_core::warn!(event = "cache.prefetch_worker_start_failed", %error, "Could not start the prefetch thread; prefetch is disabled");
            })
            .ok();
        PrefetchLayer {
            inner,
            cache,
            tracked,
            ttl_pct,
            stop,
            worker,
        }
    }

    fn track(&self, req: &Message) {
        let Some(key) = NormalizedRequestKey::from_request(req) else {
            return;
        };
        // Popularity is a hint, so a query skips it rather than wait for another thread.
        let hash = self.tracked.hash(key.as_slice());
        let Some(mut tracked) = self.tracked.try_lock_hashed(hash) else {
            return;
        };
        // A negative answer behind an alias lasts as long as its SOA allows.
        let Some(ttl) = self.cache.remaining_secs(key.as_slice()) else {
            tracked.pop(key.as_slice());
            return;
        };
        let now = Uptime::now();
        match tracked.get_mut_hashed(hash, key.as_slice()) {
            Some(entry) => {
                entry.hits = entry.hits.saturating_add(1);
                // Rescheduling would push the refresh back on every query.
                if !entry.same_answer(now, ttl) {
                    entry.schedule(now, ttl, self.ttl_pct);
                }
            }
            None => {
                let mut request = req.clone();
                request.header.id = 0;
                tracked.put(
                    key.into_owned(),
                    PrefetchEntry::new(now, ttl, self.ttl_pct, request),
                );
            }
        }
    }
}

fn is_tracked(answer: &Message) -> bool {
    answer.header.rcode == ResponseCode::NoError.0 && !answer.answers.is_empty()
}

/// The longest overdue first, so names left over come first next time.
fn take_due(
    tracked: &Tracked,
    min_hits: u32,
) -> impl Iterator<Item = (Uptime, FlightKey, Message)> {
    let now = Uptime::now();
    let mut due = BTreeMap::new();
    let mut seen = 0usize;
    for mut shard in tracked.each() {
        shard.retain(|key, entry| {
            if entry.refresh_at > now {
                return true;
            }
            if entry.hits < min_hits {
                return false;
            }
            seen += 1;
            let place = (entry.refresh_at, seen);
            let full = due.len() == MAX_PREFETCH_REFRESH_BATCH;
            if full && due.last_key_value().is_some_and(|(last, _)| *last < place) {
                return true;
            }
            due.insert(place, (key.clone(), entry.request.clone()));
            if full {
                due.pop_last();
            }
            true
        });
    }
    due.into_iter()
        .map(|((due_at, _), (key, request))| (due_at, key, request))
}

fn refresh_due(
    tracked: &Tracked,
    inner: &dyn Resolver,
    cache: &CacheHandle,
    ttl_pct: u32,
    min_hits: u32,
    stop: &Signal,
) {
    for (due_at, key, request) in take_due(tracked, min_hits) {
        if stop.is_raised() {
            break;
        }
        refresh(tracked, inner, cache, ttl_pct, (due_at, &key, &request));
    }
}

fn refresh(
    tracked: &Tracked,
    inner: &dyn Resolver,
    cache: &CacheHandle,
    ttl_pct: u32,
    (due_at, key, request): (Uptime, &FlightKey, &Message),
) {
    let ttl = match inner.refresh(request) {
        ResolveOutcome::Response(answer) if is_tracked(&answer) => {
            cache.remaining_secs(key.as_slice())
        }
        _ => None,
    };
    let mut shard = tracked.lock(key.as_slice());
    // A query may have scheduled it again meanwhile.
    let Some(entry) = shard
        .peek_mut(key)
        .filter(|entry| entry.refresh_at == due_at)
    else {
        return;
    };
    match ttl {
        // A prefetch is not a client query, so it does not count as a use.
        Some(ttl) => {
            entry.schedule(Uptime::now(), ttl, ttl_pct);
            entry.hits = 0;
        }
        None => {
            shard.pop(key);
        }
    }
}

impl Drop for PrefetchLayer {
    fn drop(&mut self) {
        self.stop.raise();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Resolver for PrefetchLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    /// A name server rule may deny the answer to every client.
    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let outcome = self.inner.resolve_outcome(req);
        if matches!(&outcome, ResolveOutcome::Response(answer) if is_tracked(answer)) {
            self.track(req);
        }
        outcome
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/prefetch.rs"]
mod tests;
