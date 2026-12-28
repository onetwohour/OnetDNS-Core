//! RFC 8767 serve-stale: answers with expired responses when the backend fails.

use std::sync::Arc;
use std::time::Duration;

use onetdns_core::flight::{FlightTable, Follower};
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::{BoundedMap, Sharded, Uptime};
use onetdns_proto::{ede_code, Edns, Message, Record, RecordType, ResponseCode};

use super::{cap_message_ttls, outcome_to_option, retarget_message};
use crate::cache::{retarget, CacheEpoch, CacheHandle, FlightKey, NormalizedRequestKey};
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// Cloned out of the store per query, so the response is shared rather than copied under the lock.
#[derive(Clone)]
struct StaleEntry {
    response: Arc<Message>,
    inserted: Uptime,
    /// Served as a normal fresh answer until then.
    fresh_until: Uptime,
    /// Until then, served only when the upstream fails.
    stale_until: Uptime,
    original_ttl: Duration,
    /// The response cache's generation when the resolution that brought it started.
    epoch: CacheEpoch,
}

impl StaleEntry {
    /// Bytes the entry holds in memory, itself and the response.
    fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + self.response.footprint()
    }
}

/// Keyed like the response cache below it.
type StaleKey = FlightKey;
type StaleStore = Arc<Sharded<BoundedMap<StaleKey, StaleEntry>>>;

/// How long answers are kept, and the TTL bounds they are stored with.
#[derive(Clone, Copy)]
struct Keep {
    /// How long past expiry an answer may still be served.
    max_stale: Duration,
    min_ttl: u32,
    max_ttl: u32,
}

/// The stale answer goes out unrefreshed until a later query finds a thread free. Runs per query,
/// so only powers of two are logged.
fn stale_refresh_not_submitted() {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "cache.stale_refresh_dropped", count = count, "No thread was free to refresh a stale answer; it is served as it is until a later query refreshes it");
    }
}

/// Reduces TTLs by the time passed and drops expired records; OPT is left alone, since its TTL
/// field is not a TTL.
fn age_fresh_records(records: &mut Vec<Record>, elapsed_secs: u64) {
    records.retain_mut(|record| {
        if record.rtype == RecordType::OPT {
            return true;
        }
        let remaining = u64::from(record.ttl).saturating_sub(elapsed_secs);
        if remaining == 0 {
            false
        } else {
            record.ttl = remaining as u32;
            true
        }
    });
}

/// Serves an expired answer when the upstream cannot answer, on the view that a slightly old answer
/// beats none. The grace period and the retry timing come from the config.
pub struct ServeStaleLayer {
    inner: Arc<dyn Resolver>,
    store: StaleStore,
    /// The response cache below. An entry is served only under the generation it was stored in, so
    /// clearing the cache clears this store too.
    cache: CacheHandle,
    keep: Keep,
    /// TTL put on stale answers.
    reply_ttl: u32,
    /// Serving a stale answer restarts its window.
    ttl_reset: bool,
    /// Once the refresh has taken this long, the stale answer goes out first; None waits to the
    /// end.
    client_timeout: Option<Duration>,
    /// Serve the expired answer without waiting and refresh in the background.
    stale_first: bool,
    /// The refreshes under way. Each holds a refresh thread, so those bound them.
    refreshing: Arc<FlightTable<StaleKey, ResolveOutcome>>,
    /// Set while this layer is being dropped.
    stop: Arc<std::sync::atomic::AtomicBool>,
    /// Set while the whole server shuts down.
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// A refresh resolves what the query that started it would have, so its thread comes out of
    /// the budget the query's would.
    refreshes: Arc<Pool<Closures>>,
}

impl ServeStaleLayer {
    /// `cache` is the response cache `inner` answers from.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inner: Arc<dyn Resolver>,
        cache: CacheHandle,
        max_stale: Duration,
        cap: usize,
        min_ttl: u32,
        max_ttl: u32,
        reply_ttl: u32,
        ttl_reset: bool,
        client_timeout: Option<Duration>,
        stale_first: bool,
    ) -> Self {
        let cap = cap.max(1);
        ServeStaleLayer {
            inner,
            store: Arc::new(Sharded::weighted_maps(cap, crate::cache::ENTRY_ALLOWANCE)),
            cache,
            keep: Keep {
                max_stale,
                min_ttl,
                max_ttl,
            },
            // RFC 8767 requires stale records to carry a TTL above 0. With 0, the receiver could
            // not cache it and would ask again at once, flooding queries while the upstream is
            // down, the very situation this feature exists to prevent.
            reply_ttl: reply_ttl.max(1),
            ttl_reset,
            client_timeout: client_timeout.filter(|d| !d.is_zero()),
            stale_first,
            // A refresh ends without an outcome when it stops with the layer or panics.
            refreshing: Arc::new(FlightTable::new(|| {
                ResolveOutcome::Failure(ResolveFailure::Permanent(None))
            })),
            stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            shutdown: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            refreshes: Pool::new("onetdns-stale-refresh", Closures, 0),
        }
    }

    /// False when no thread is free for the refresh; the job is dropped then.
    fn submit_refresh(&self, job: impl FnOnce() + Send + 'static) -> bool {
        self.refreshes.submit(Box::new(job)).is_ok()
    }

    /// So refreshes do not hold up shutdown.
    pub fn with_shutdown(mut self, shutdown: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.shutdown = shutdown;
        self
    }

    /// Puts what a successful response, NOERROR or NXDOMAIN, brings in place of what was stored
    /// (RFC 8767). One that cannot be served stale, such as a denial, removes the old answer: the
    /// old answer no longer stands. `epoch` is taken before the resolution that brought it started.
    fn store_answer_shared(
        store: &StaleStore,
        keep: Keep,
        epoch: CacheEpoch,
        request: &Message,
        key: StaleKey,
        answer: &Message,
    ) {
        let rcode = answer.header.rcode;
        if rcode != ResponseCode::NoError.0 && rcode != ResponseCode::NXDomain.0 {
            return;
        }
        let entry = Self::stale_entry(keep, epoch, request, answer);
        let mut shard = store.lock(key.as_slice());
        match entry {
            Some(entry) => {
                let bytes = key.as_slice().len() + entry.footprint();
                shard.put_weighted(key, entry, bytes);
            }
            None => {
                shard.pop(key.as_slice());
            }
        }
    }

    /// None for a response lacking the asked answer: once stored, it would be served when the
    /// upstream is down.
    fn stale_entry(
        keep: Keep,
        epoch: CacheEpoch,
        request: &Message,
        answer: &Message,
    ) -> Option<StaleEntry> {
        let Keep {
            max_stale,
            min_ttl,
            max_ttl,
        } = keep;
        if answer.header.rcode != ResponseCode::NoError.0
            || !onetdns_proto::alias::answers_question(request, &answer.answers)
        {
            return None;
        }
        let mut ttl = answer
            .answers
            .iter()
            .filter(|record| record.rtype != RecordType::OPT)
            .map(|record| record.ttl)
            .min()
            .unwrap_or(0)
            .clamp(min_ttl, max_ttl);
        let mut stored = answer.clone();
        for record in &mut stored.answers {
            if record.rtype != RecordType::OPT {
                record.ttl = record.ttl.clamp(min_ttl, max_ttl);
            }
        }
        for record in stored
            .authorities
            .iter_mut()
            .chain(stored.additionals.iter_mut())
        {
            if record.rtype != RecordType::OPT {
                record.ttl = record.ttl.min(max_ttl);
            }
        }
        let dnssec_cap = crate::cache::cache_dnssec_ttl_cap(
            answer.header.authentic_data,
            &answer.answers,
            &answer.authorities,
            &answer.additionals,
        )?;
        ttl = ttl.min(dnssec_cap);
        cap_message_ttls(&mut stored, dnssec_cap);
        if ttl == 0 {
            return None;
        }
        let now = Uptime::now();
        let fresh_until = now + Duration::from_secs(u64::from(ttl));
        Some(StaleEntry {
            response: Arc::new(stored),
            inserted: now,
            fresh_until,
            stale_until: fresh_until + max_stale,
            original_ttl: Duration::from_secs(u64::from(ttl)),
            epoch,
        })
    }

    /// Keeps what a resolution started under `epoch` brought. An answer with a name server rule
    /// removes the entry: a stale answer served in its place would skip the rule.
    fn settle_shared(
        store: &StaleStore,
        keep: Keep,
        epoch: CacheEpoch,
        request: &Message,
        key: StaleKey,
        outcome: &ResolveOutcome,
    ) {
        match outcome {
            ResolveOutcome::Response(answer) => {
                Self::store_answer_shared(store, keep, epoch, request, key, answer);
            }
            ResolveOutcome::NsRule(..) => {
                store.lock(key.as_slice()).pop(key.as_slice());
            }
            ResolveOutcome::Failure(_) => {}
        }
    }

    #[cfg(test)]
    fn store_answer(&self, request: &Message, key: StaleKey, answer: &Message) {
        let epoch = self.cache.epoch();
        Self::store_answer_shared(&self.store, self.keep, epoch, request, key, answer);
    }

    fn settle(
        &self,
        epoch: CacheEpoch,
        request: &Message,
        key: StaleKey,
        outcome: &ResolveOutcome,
    ) {
        Self::settle_shared(&self.store, self.keep, epoch, request, key, outcome);
    }

    /// Removes the entry once its stale window has passed too, or once the cache below was cleared
    /// after the resolution that brought it started.
    fn cached(&self, key: &[u8]) -> Option<StaleEntry> {
        let now = Uptime::now();
        let epoch = self.cache.epoch();
        let hash = self.store.hash(key);
        let mut store = self.store.lock_hashed(hash);
        let entry = store.get_mut_hashed(hash, key)?;
        if entry.stale_until <= now || entry.epoch != epoch {
            store.pop(key);
            return None;
        }
        Some(entry.clone())
    }

    /// With TTLs reduced by the time passed until `now`, when the entry was found fresh; by a later
    /// time its answer records may have run out.
    fn build_fresh(&self, request: &Message, entry: &StaleEntry, now: Uptime) -> Message {
        let elapsed = now.saturating_duration_since(entry.inserted).as_secs();
        let mut response = retarget_message(Message::clone(&entry.response), request);
        age_fresh_records(&mut response.answers, elapsed);
        age_fresh_records(&mut response.authorities, elapsed);
        age_fresh_records(&mut response.additionals, elapsed);
        response
    }

    /// Puts the configured short TTL on it; with the original TTL, clients would hold the old
    /// answer longer. Records are judged at `now`, when the entry was found servable: an answer
    /// record lasts at least as long as its entry, so none drops out of an answer still served.
    fn build_stale(&self, request: &Message, entry: &StaleEntry, now: Uptime) -> Message {
        let mut response = retarget_message(Message::clone(&entry.response), request);

        response.header.authentic_data = false;
        let keep_stale = |records: &mut Vec<Record>| {
            records.retain_mut(|record| {
                if record.rtype == RecordType::OPT {
                    return true;
                }
                let record_ttl = Duration::from_secs(u64::from(record.ttl));
                let record_stale_until = if record_ttl >= entry.original_ttl {
                    entry
                        .stale_until
                        .checked_add(record_ttl - entry.original_ttl)
                } else {
                    entry
                        .stale_until
                        .checked_sub(entry.original_ttl - record_ttl)
                };
                let still_eligible =
                    record_stale_until.is_some_and(|stale_until| stale_until > now);
                if !still_eligible {
                    return false;
                }
                record.ttl = self.reply_ttl;
                true
            });
        };
        keep_stale(&mut response.answers);
        keep_stale(&mut response.authorities);
        keep_stale(&mut response.additionals);
        let mut edns = request
            .opt()
            .and_then(Edns::from_record)
            .unwrap_or_default();
        edns.extended_rcode = 0;
        edns.version = 0;
        edns.options
            .retain(|(code, _)| *code != onetdns_proto::EDE_OPTION);
        edns.push_ede(ede_code::STALE_ANSWER, "stale answer");
        response.additionals.retain(|r| r.rtype != RecordType::OPT);
        response.additionals.push(edns.try_to_record().expect(
            "A record that trims existing EDNS options and adds a fixed EDE can always be encoded",
        ));
        response
    }

    /// A refresh may have replaced the answer meanwhile, and the new one lasts longer.
    fn extend_stale_if_configured(&self, key: &[u8], now: Uptime) {
        if !self.ttl_reset {
            return;
        }
        if let Some(entry) = self.store.lock(key).get_mut(key) {
            entry.stale_until = entry.stale_until.max(now + self.keep.max_stale);
        }
    }

    /// Joins the refresh of `key` under way, or starts one on a refresh thread. None while the
    /// layer stops, and when no thread is free.
    fn spawn_refresh(&self, request: &Message, key: &StaleKey) -> Option<Follower<ResolveOutcome>> {
        if self.stop.load(std::sync::atomic::Ordering::Relaxed)
            || self.shutdown.load(std::sync::atomic::Ordering::Relaxed)
        {
            return None;
        }
        let (refresh, leader) = self.refreshing.follow(key.clone());
        let Some(leader) = leader else {
            return Some(refresh);
        };
        let request = request.clone();
        let key = key.clone();
        let inner = self.inner.clone();
        let store = self.store.clone();
        let stop = self.stop.clone();
        let shutdown = self.shutdown.clone();
        let keep = self.keep;
        // Before the refresh is submitted, so before its resolution starts.
        let epoch = self.cache.epoch();
        let submitted = self.submit_refresh(move || {
            if stop.load(std::sync::atomic::Ordering::Relaxed)
                || shutdown.load(std::sync::atomic::Ordering::Relaxed)
            {
                return;
            }
            let outcome = inner.resolve_outcome(&request);
            if !stop.load(std::sync::atomic::Ordering::Relaxed)
                && !shutdown.load(std::sync::atomic::Ordering::Relaxed)
            {
                Self::settle_shared(&store, keep, epoch, &request, key, &outcome);
            }
            leader.finish(&outcome);
        });
        if !submitted {
            stale_refresh_not_submitted();
            return None;
        }
        Some(refresh)
    }

    /// Waits for the refresh until it has taken `timeout`, then the stale answer goes out first;
    /// queries that come later do not wait again for a refresh that has already been too slow. Once
    /// the stale window has closed, the query waits for the inner layers as one with nothing stored
    /// does. None when no refresh started and the window has closed.
    fn resolve_with_timeout(
        &self,
        request: &Message,
        key: &StaleKey,
        entry: &StaleEntry,
        timeout: Duration,
    ) -> Option<ResolveOutcome> {
        let refresh = self.spawn_refresh(request, key);
        let early = refresh
            .as_ref()
            .and_then(|refresh| refresh.wait_until_age(timeout));
        if early.as_ref().is_none_or(failed) {
            if let Some(stale) = self.stale_now(request, key, entry) {
                return Some(stale);
            }
        }
        let outcome = early.or_else(|| refresh.map(Follower::land))?;
        Some(outcome.map_answer(|answer| retarget(answer, request)))
    }

    /// The stale answer, while its window is still open.
    fn stale_now(
        &self,
        request: &Message,
        key: &StaleKey,
        entry: &StaleEntry,
    ) -> Option<ResolveOutcome> {
        let now = Uptime::now();
        if entry.stale_until <= now {
            return None;
        }
        self.extend_stale_if_configured(key.as_slice(), now);
        Some(ResolveOutcome::Response(
            self.build_stale(request, entry, now),
        ))
    }
}

/// Whether the inner layers failed to answer. The response cache answers SERVFAIL while it
/// remembers a recent failure. An answer with a name server rule never counts: a stale answer in
/// its place would skip the rule.
fn failed(outcome: &ResolveOutcome) -> bool {
    match outcome {
        ResolveOutcome::Response(answer) => answer.header.rcode == ResponseCode::ServFail.0,
        ResolveOutcome::NsRule(..) => false,
        ResolveOutcome::Failure(_) => true,
    }
}

impl Drop for ServeStaleLayer {
    /// Waits for running refreshes; otherwise a refresh would touch what is already gone. The
    /// refresh threads leave with the layer, so their places come back at once.
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.refreshes.close(None);
    }
}

impl Resolver for ServeStaleLayer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(request))
    }

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        let Some(key) = NormalizedRequestKey::from_request(request) else {
            return self.inner.resolve_outcome(request);
        };
        let now = Uptime::now();
        let cached = self.cached(key.as_slice());

        if let Some(entry) = cached.as_ref().filter(|entry| entry.fresh_until > now) {
            return ResolveOutcome::Response(self.build_fresh(request, entry, now));
        }
        // Past a fresh hit, the answer is stored or a refresh started, and either keeps the key.
        let key = key.into_owned();

        if let Some(entry) = cached.as_ref().filter(|_| self.stale_first) {
            if let Some(stale) = self.stale_now(request, &key, entry) {
                self.spawn_refresh(request, &key);
                return stale;
            }
        }
        if let (Some(entry), Some(timeout)) = (&cached, self.client_timeout) {
            if let Some(outcome) = self.resolve_with_timeout(request, &key, entry, timeout) {
                return outcome;
            }
        }

        let epoch = self.cache.epoch();
        let outcome = self.inner.resolve_outcome(request);
        if !failed(&outcome) {
            self.settle(epoch, request, key, &outcome);
            return outcome;
        }
        cached
            .and_then(|entry| self.stale_now(request, &key, &entry))
            .unwrap_or(outcome)
    }

    fn refresh(&self, request: &Message) -> ResolveOutcome {
        let epoch = self.cache.epoch();
        let outcome = self.inner.refresh(request);
        if let Some(key) = FlightKey::from_request(request) {
            self.settle(epoch, request, key, &outcome);
        }
        outcome
    }
}

#[cfg(test)]
mod tests;
