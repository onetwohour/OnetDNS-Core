use std::sync::Arc;
use std::time::Duration;

use onetdns_core::flight::{FlightTable, Follower};
use onetdns_core::signal::Signal;
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::{BoundedMap, Sharded, Uptime};
use onetdns_proto::{ede_code, Edns, Message, Record, RecordType, ResponseCode};

use super::{cap_message_ttls, retarget_message};
use crate::cache::{retarget, CacheEpoch, CacheHandle, FlightKey, NormalizedRequestKey};
use crate::native::{Cx, ResolveFailure, ResolveOutcome};

#[derive(Clone)]
struct StaleEntry {
    response: Arc<Message>,
    inserted: Uptime,
    fresh_until: Uptime,
    stale_until: Uptime,
    original_ttl: Duration,
    epoch: CacheEpoch,
}

impl StaleEntry {
    fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + self.response.footprint()
    }
}

type StaleKey = FlightKey;
type Refresh = dyn Fn(&Message) -> ResolveOutcome + Send + Sync;
type StaleStore = Arc<Sharded<BoundedMap<StaleKey, StaleEntry>>>;

#[derive(Clone, Copy)]
struct Keep {
    max_stale: Duration,
    min_ttl: u32,
    max_ttl: u32,
}

/// Per query, so only powers of two are logged.
fn stale_refresh_not_submitted() {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "cache.stale_refresh_dropped", count = count, "No thread was free to refresh a stale answer; it is served as it is until a later query refreshes it");
    }
}

/// OPT is left alone, since its TTL field is not a TTL.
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

pub struct ServeStaleLayer {
    refresh: Arc<Refresh>,
    store: StaleStore,
    /// Clearing the cache below clears this store too.
    cache: CacheHandle,
    keep: Keep,
    reply_ttl: u32,
    ttl_reset: bool,
    client_timeout: Option<Duration>,
    stale_first: bool,
    refreshing: Arc<FlightTable<StaleKey, ResolveOutcome>>,
    stop: Arc<Signal>,
    shutdown: Arc<Signal>,
    refreshes: Arc<Pool<Closures>>,
}

impl ServeStaleLayer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        refresh: impl Fn(&Message) -> ResolveOutcome + Send + Sync + 'static,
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
            refresh: Arc::new(refresh),
            store: Arc::new(Sharded::weighted_maps(cap, crate::cache::ENTRY_ALLOWANCE)),
            cache,
            keep: Keep {
                max_stale,
                min_ttl,
                max_ttl,
            },
            // RFC 8767 requires a TTL above 0; with 0 clients would ask again at once.
            reply_ttl: reply_ttl.max(1),
            ttl_reset,
            client_timeout: client_timeout.filter(|d| !d.is_zero()),
            stale_first,
            refreshing: Arc::new(FlightTable::new(|| {
                ResolveOutcome::Failure(ResolveFailure::Permanent(None))
            })),
            stop: Arc::default(),
            shutdown: Arc::default(),
            refreshes: Pool::new("onetdns-stale-refresh", Closures, 0),
        }
    }

    fn submit_refresh(&self, job: impl FnOnce() + Send + 'static) -> bool {
        self.refreshes.submit(Box::new(job)).is_ok()
    }

    pub fn with_shutdown(mut self, shutdown: Arc<Signal>) -> Self {
        self.shutdown = shutdown;
        self
    }

    /// RFC 8767: one that cannot be served stale still ends the old answer.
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

    /// A stale answer in its place would skip a name server rule.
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

    fn build_fresh(&self, request: &Message, entry: &StaleEntry, now: Uptime) -> Message {
        let elapsed = now.saturating_duration_since(entry.inserted).as_secs();
        let mut response = retarget_message(Message::clone(&entry.response), request);
        age_fresh_records(&mut response.answers, elapsed);
        age_fresh_records(&mut response.authorities, elapsed);
        age_fresh_records(&mut response.additionals, elapsed);
        response
    }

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
                    entry.stale_until + (record_ttl - entry.original_ttl)
                } else {
                    entry.stale_until - (entry.original_ttl - record_ttl)
                };
                if record_stale_until <= now {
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

    fn spawn_refresh(
        &self,
        request: &Message,
        key: &StaleKey,
    ) -> Option<Follower<StaleKey, ResolveOutcome>> {
        if self.stop.is_raised() || self.shutdown.is_raised() {
            return None;
        }
        let (refresh, leader) = self.refreshing.follow(key.clone());
        let Some(leader) = leader else {
            return Some(refresh);
        };
        let request = request.clone();
        let key = key.clone();
        let resolve = self.refresh.clone();
        let store = self.store.clone();
        let stop = self.stop.clone();
        let shutdown = self.shutdown.clone();
        let keep = self.keep;
        // Before the refresh is submitted, so before its resolution starts.
        let epoch = self.cache.epoch();
        let submitted = self.submit_refresh(move || {
            if stop.is_raised() || shutdown.is_raised() {
                return;
            }
            let outcome = resolve(&request);
            if !stop.is_raised() && !shutdown.is_raised() {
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

    /// Later queries do not wait again for a refresh already too slow.
    async fn resolve_with_timeout(
        &self,
        cx: &Cx<'_, '_>,
        request: &Message,
        key: &StaleKey,
        entry: &StaleEntry,
        timeout: Duration,
    ) -> Option<ResolveOutcome> {
        let refresh = self.spawn_refresh(request, key);
        let early = match &refresh {
            Some(refresh) => cx.net.land_within(refresh, timeout).await,
            None => None,
        };
        if early.as_ref().is_none_or(failed) {
            if let Some(stale) = self.stale_now(request, key.as_slice(), entry) {
                return Some(stale);
            }
        }
        Some(early?.map_answer(|answer| retarget(answer, request)))
    }

    fn stale_now(
        &self,
        request: &Message,
        key: &[u8],
        entry: &StaleEntry,
    ) -> Option<ResolveOutcome> {
        let now = Uptime::now();
        if entry.stale_until <= now {
            return None;
        }
        self.extend_stale_if_configured(key, now);
        Some(ResolveOutcome::Response(
            self.build_stale(request, entry, now),
        ))
    }
}

impl ServeStaleLayer {
    pub(crate) fn epoch(&self) -> CacheEpoch {
        self.cache.epoch()
    }

    pub(crate) async fn find(&self, cx: &Cx<'_, '_>, request: &Message) -> Option<ResolveOutcome> {
        if cx.refresh {
            return None;
        }
        let (key, entry) = {
            let key = NormalizedRequestKey::from_request(request)?;
            let entry = self.cached(key.as_slice())?;
            let now = Uptime::now();
            if entry.fresh_until > now {
                let fresh = self.build_fresh(request, &entry, now);
                return Some(ResolveOutcome::Response(fresh));
            }
            (key.into_owned(), entry)
        };
        if self.stale_first {
            if let Some(stale) = self.stale_now(request, key.as_slice(), &entry) {
                self.spawn_refresh(request, &key);
                return Some(stale);
            }
        }
        let timeout = self.client_timeout?;
        self.resolve_with_timeout(cx, request, &key, &entry, timeout)
            .await
    }

    pub(crate) fn settle(
        &self,
        cx: &Cx<'_, '_>,
        epoch: CacheEpoch,
        request: &Message,
        outcome: ResolveOutcome,
    ) -> ResolveOutcome {
        let Some(key) = NormalizedRequestKey::from_request(request) else {
            return outcome;
        };
        if !failed(&outcome) {
            let key = key.into_owned();
            Self::settle_shared(&self.store, self.keep, epoch, request, key, &outcome);
            return outcome;
        }
        if cx.refresh {
            return outcome;
        }
        self.cached(key.as_slice())
            .and_then(|entry| self.stale_now(request, key.as_slice(), &entry))
            .unwrap_or(outcome)
    }
}

/// The response cache answers SERVFAIL while it remembers a failure.
fn failed(outcome: &ResolveOutcome) -> bool {
    match outcome {
        ResolveOutcome::Response(answer) => answer.header.rcode == ResponseCode::ServFail.0,
        ResolveOutcome::NsRule(..) => false,
        ResolveOutcome::Failure(_) => true,
    }
}

impl Drop for ServeStaleLayer {
    /// Otherwise a refresh would touch what is already gone.
    fn drop(&mut self) {
        self.stop.raise();
        self.refreshes.close(None);
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/serve_stale.rs"]
mod tests;
