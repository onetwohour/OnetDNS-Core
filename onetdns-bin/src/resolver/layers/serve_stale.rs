//! RFC 8767 serve-stale: answers with expired responses when the backend fails.

use std::collections::HashSet;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

use onetdns_core::workers::Pool;
use onetdns_core::{BoundedMap, MutexExt, Sharded, Uptime};
use onetdns_proto::{ede_code, Edns, Message, Record, RecordType, ResponseCode};

use super::{cap_message_ttls, outcome_to_option, retarget_message};
use crate::cache::{FlightKey, NormalizedRequestKey};
use crate::native::{ResolveOutcome, Resolver};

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
/// Running refresh count, and the condvar waiting for it to reach 0.
type StaleJobs = Arc<(Mutex<usize>, Condvar)>;

/// A refresh resolves what the query that started it would have, so its thread comes out of the
/// budget the query's would.
static REFRESHES: Pool = Pool::new("onetdns-stale-refresh");

/// Clears the in-flight mark and wakes waiters when a refresh ends.
struct StaleRefreshGuard {
    inflight: Arc<Mutex<HashSet<StaleKey>>>,
    key: StaleKey,
    jobs: StaleJobs,
}

impl Drop for StaleRefreshGuard {
    /// A mark left behind would keep that name from ever refreshing again.
    fn drop(&mut self) {
        self.inflight.lock_recover().remove(&self.key);
        let (count, wake) = &*self.jobs;
        let mut count = count.lock_recover();
        *count = count.saturating_sub(1);
        wake.notify_all();
    }
}

/// False when no thread is free for the refresh; the job is dropped then.
fn submit_stale_refresh(job: impl FnOnce() + Send + 'static) -> bool {
    REFRESHES.try_run(job).is_ok()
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
    /// How long past expiry an answer may still be served.
    max_stale: Duration,
    min_ttl: u32,
    max_ttl: u32,
    /// TTL put on stale answers.
    reply_ttl: u32,
    /// A successful refresh restarts the stale window.
    ttl_reset: bool,
    /// Past this, the stale answer goes out first; None waits to the end.
    client_timeout: Option<Duration>,
    /// Serve the expired answer without waiting and refresh in the background.
    stale_first: bool,
    inflight: Arc<Mutex<HashSet<StaleKey>>>,
    /// Set while this layer is being dropped.
    stop: Arc<std::sync::atomic::AtomicBool>,
    /// Set while the whole server shuts down.
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    jobs: StaleJobs,
}

impl ServeStaleLayer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inner: Arc<dyn Resolver>,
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
            max_stale,
            min_ttl,
            max_ttl,
            // RFC 8767 requires stale records to carry a TTL above 0. With 0, the receiver could
            // not cache it and would ask again at once, flooding queries while the upstream is
            // down, the very situation this feature exists to prevent.
            reply_ttl: reply_ttl.max(1),
            ttl_reset,
            client_timeout: client_timeout.filter(|d| !d.is_zero()),
            stale_first,
            inflight: Arc::new(Mutex::new(HashSet::new())),
            stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            shutdown: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            jobs: Arc::new((Mutex::new(0), Condvar::new())),
        }
    }

    /// So refreshes do not hold up shutdown.
    pub fn with_shutdown(mut self, shutdown: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.shutdown = shutdown;
        self
    }

    /// Checks eligibility: a response lacking the requested answer, once stored, would be served
    /// when the upstream is down.
    fn store_answer_shared(
        store: &StaleStore,
        max_stale: Duration,
        min_ttl: u32,
        max_ttl: u32,
        request: &Message,
        key: StaleKey,
        answer: &Message,
    ) {
        if answer.header.rcode != ResponseCode::NoError.0
            || !onetdns_proto::alias::answers_question(request, &answer.answers)
        {
            return;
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
        let Some(dnssec_cap) = crate::cache::cache_dnssec_ttl_cap(
            answer.header.authentic_data,
            &answer.answers,
            &answer.authorities,
            &answer.additionals,
        ) else {
            return;
        };
        ttl = ttl.min(dnssec_cap);
        cap_message_ttls(&mut stored, dnssec_cap);
        if ttl == 0 {
            return;
        }
        let now = Uptime::now();
        let fresh_until = now + Duration::from_secs(u64::from(ttl));
        let stale_until = fresh_until + max_stale;
        let entry = StaleEntry {
            response: Arc::new(stored),
            inserted: now,
            fresh_until,
            stale_until,
            original_ttl: Duration::from_secs(u64::from(ttl)),
        };
        let bytes = key.as_slice().len() + entry.footprint();
        store.lock(key.as_slice()).put_weighted(key, entry, bytes);
    }

    /// Keeps what a resolution brought. An answer with a name server rule removes the entry: a
    /// stale answer served in its place would skip the rule.
    fn settle_shared(
        store: &StaleStore,
        max_stale: Duration,
        min_ttl: u32,
        max_ttl: u32,
        request: &Message,
        key: StaleKey,
        outcome: &ResolveOutcome,
    ) {
        match outcome {
            ResolveOutcome::Response(answer) => {
                Self::store_answer_shared(store, max_stale, min_ttl, max_ttl, request, key, answer);
            }
            ResolveOutcome::NsRule(..) => {
                store.lock(key.as_slice()).pop(key.as_slice());
            }
            ResolveOutcome::Failure(_) => {}
        }
    }

    #[cfg(test)]
    fn store_answer(&self, request: &Message, key: StaleKey, answer: &Message) {
        Self::store_answer_shared(
            &self.store,
            self.max_stale,
            self.min_ttl,
            self.max_ttl,
            request,
            key,
            answer,
        );
    }

    fn settle(&self, request: &Message, key: StaleKey, outcome: &ResolveOutcome) {
        Self::settle_shared(
            &self.store,
            self.max_stale,
            self.min_ttl,
            self.max_ttl,
            request,
            key,
            outcome,
        );
    }

    /// Removes the entry once its stale window has passed too.
    fn cached(&self, key: &[u8]) -> Option<StaleEntry> {
        let now = Uptime::now();
        let hash = self.store.hash(key);
        let mut store = self.store.lock_hashed(hash);
        let entry = store.get_mut_hashed(hash, key)?;
        if entry.stale_until <= now {
            store.pop(key);
            return None;
        }
        Some(entry.clone())
    }

    /// With TTLs reduced by the time passed.
    fn build_fresh(&self, request: &Message, entry: &StaleEntry) -> Message {
        let elapsed = Uptime::now()
            .saturating_duration_since(entry.inserted)
            .as_secs();
        let mut response = retarget_message(Message::clone(&entry.response), request);
        age_fresh_records(&mut response.answers, elapsed);
        age_fresh_records(&mut response.authorities, elapsed);
        age_fresh_records(&mut response.additionals, elapsed);
        response
    }

    /// Puts the configured short TTL on it; with the original TTL, clients would hold the old
    /// answer longer.
    fn build_stale(&self, request: &Message, entry: &StaleEntry) -> Message {
        let mut response = retarget_message(Message::clone(&entry.response), request);

        response.header.authentic_data = false;
        let now = Uptime::now();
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

    fn extend_stale_if_configured(&self, key: &[u8]) {
        if !self.ttl_reset {
            return;
        }
        if let Some(entry) = self.store.lock(key).get_mut(key) {
            entry.stale_until = Uptime::now() + self.max_stale;
        }
    }

    /// False while stopping, or when the name is already refreshing. A mark lasts only as long as
    /// its refresh holds a thread, so the threads bound the marks.
    fn begin_refresh(&self, key: &StaleKey) -> bool {
        if self.stop.load(std::sync::atomic::Ordering::Relaxed)
            || self.shutdown.load(std::sync::atomic::Ordering::Relaxed)
        {
            return false;
        }
        let mut inflight = self.inflight.lock_recover();
        if !inflight.insert(key.clone()) {
            return false;
        }
        let (count, _) = &*self.jobs;
        let mut count = count.lock_recover();
        *count = count.saturating_add(1);
        true
    }

    fn spawn_refresh(&self, request: Message, key: StaleKey) {
        if !self.begin_refresh(&key) {
            return;
        }
        let inner = self.inner.clone();
        let store = self.store.clone();
        let inflight = self.inflight.clone();
        let jobs = self.jobs.clone();
        let stop = self.stop.clone();
        let shutdown = self.shutdown.clone();
        let max_stale = self.max_stale;
        let min_ttl = self.min_ttl;
        let max_ttl = self.max_ttl;
        let guard = StaleRefreshGuard {
            inflight,
            key: key.clone(),
            jobs,
        };
        let submitted = submit_stale_refresh(move || {
            let _guard = guard;
            if stop.load(std::sync::atomic::Ordering::Relaxed)
                || shutdown.load(std::sync::atomic::Ordering::Relaxed)
            {
                return;
            }
            let outcome = inner.resolve_outcome(&request);
            if !stop.load(std::sync::atomic::Ordering::Relaxed)
                && !shutdown.load(std::sync::atomic::Ordering::Relaxed)
            {
                Self::settle_shared(
                    &store,
                    max_stale,
                    min_ttl,
                    max_ttl,
                    &request,
                    key.clone(),
                    &outcome,
                );
            }
        });
        if !submitted {
            stale_refresh_not_submitted();
        }
    }

    /// Asks the inner layer with a deadline, so the cached answer can go out first once it passes.
    /// None when the inner layers failed or did not answer in time.
    fn resolve_with_timeout(
        &self,
        request: &Message,
        key: &StaleKey,
        timeout: Duration,
    ) -> Option<ResolveOutcome> {
        if !self.begin_refresh(key) {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let inner = self.inner.clone();
        let request_owned = request.clone();
        let store = self.store.clone();
        let inflight = self.inflight.clone();
        let jobs = self.jobs.clone();
        let stop = self.stop.clone();
        let shutdown = self.shutdown.clone();
        let key_owned = key.clone();
        let max_stale = self.max_stale;
        let min_ttl = self.min_ttl;
        let max_ttl = self.max_ttl;
        let guard = StaleRefreshGuard {
            inflight,
            key: key_owned.clone(),
            jobs,
        };
        if !submit_stale_refresh(move || {
            let _guard = guard;
            if stop.load(std::sync::atomic::Ordering::Relaxed)
                || shutdown.load(std::sync::atomic::Ordering::Relaxed)
            {
                return;
            }
            let outcome = inner.resolve_outcome(&request_owned);
            if !stop.load(std::sync::atomic::Ordering::Relaxed)
                && !shutdown.load(std::sync::atomic::Ordering::Relaxed)
            {
                Self::settle_shared(
                    &store,
                    max_stale,
                    min_ttl,
                    max_ttl,
                    &request_owned,
                    key_owned.clone(),
                    &outcome,
                );
            }
            let _ = tx.send(outcome);
        }) {
            stale_refresh_not_submitted();
            return None;
        }
        match rx.recv_timeout(timeout) {
            Ok(outcome) if !failed(&outcome) => Some(outcome),
            Ok(_) | Err(_) => None,
        }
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
    /// Waits for running refreshes; otherwise a refresh would touch what is already gone.
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (count, wake) = &*self.jobs;
        let mut count = count.lock_recover();
        while *count != 0 {
            count = wake.wait(count).unwrap_or_else(|error| error.into_inner());
        }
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

        if let Some(entry) = &cached {
            if entry.fresh_until > now {
                return ResolveOutcome::Response(self.build_fresh(request, entry));
            }
            if self.stale_first && entry.stale_until > now {
                self.spawn_refresh(request.clone(), key.into_owned());
                return ResolveOutcome::Response(self.build_stale(request, entry));
            }
        }
        // Past a fresh hit, the answer is stored or a refresh started, and either keeps the key.
        let key = key.into_owned();

        if let (Some(entry), Some(timeout)) = (&cached, self.client_timeout) {
            if entry.stale_until > now {
                if let Some(outcome) = self.resolve_with_timeout(request, &key, timeout) {
                    return outcome;
                }
                self.extend_stale_if_configured(key.as_slice());
                return ResolveOutcome::Response(self.build_stale(request, entry));
            }
        }

        let outcome = self.inner.resolve_outcome(request);
        if !failed(&outcome) {
            self.settle(request, key, &outcome);
            return outcome;
        }
        match cached.filter(|entry| entry.stale_until > Uptime::now()) {
            Some(entry) => {
                self.extend_stale_if_configured(key.as_slice());
                ResolveOutcome::Response(self.build_stale(request, &entry))
            }
            None => outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use onetdns_core::{FilterVerdict, MutexExt};
    use onetdns_proto::{ede_code, Edns, Message, Name, RData, Record, RecordType, ResponseCode};

    use crate::cache::MAX_CACHED_REQUEST_WIRE;
    use crate::resolver::layers::answer_message;

    fn key(request: &Message) -> FlightKey {
        FlightKey::from_request(request).unwrap()
    }

    fn stored(layer: &ServeStaleLayer) -> usize {
        layer.store.each().map(|store| store.len()).sum()
    }
    use crate::native::Resolver;

    /// Answers once, then fails.
    struct FailAfterFirst {
        n: AtomicU32,
    }
    impl Resolver for FailAfterFirst {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let c = self.n.fetch_add(1, Ordering::SeqCst);
            if c == 0 {
                let q = req.questions.first().unwrap();
                let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
                m.answers.push(Record::new(
                    q.name.clone(),
                    1,
                    RData::A(Ipv4Addr::new(5, 6, 7, 8)),
                ));
                Some(m)
            } else {
                None
            }
        }
    }

    #[test]
    fn serve_stale_on_failure() {
        let inner = Arc::new(FailAfterFirst {
            n: AtomicU32::new(0),
        });
        let layer = ServeStaleLayer::new(
            inner,
            Duration::from_secs(3600),
            1024,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );

        let r1 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
        assert_eq!(r1.answers.len(), 1);

        std::thread::sleep(Duration::from_millis(1100));

        let r2 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
        assert_eq!(r2.answers.len(), 1);
        match &r2.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(5, 6, 7, 8)),
            _ => panic!("stale A 기대"),
        }
        assert_eq!(r2.answers[0].ttl, 30, "stale은 짧은 TTL");

        let opt = r2.opt().expect("stale 응답에 OPT");
        let (code, _) = Edns::from_record(opt).unwrap().ede().expect("EDE");
        assert_eq!(code, ede_code::STALE_ANSWER);
    }

    #[test]
    fn serve_stale_reply_ttl_is_never_zero() {
        let layer = ServeStaleLayer::new(
            Mock::new(1, ResponseCode::ServFail.0),
            Duration::from_secs(60),
            16,
            0,
            86_400,
            0,
            false,
            None,
            false,
        );
        let request = query("stale.example", RecordType::A);
        let entry = StaleEntry {
            response: Arc::new(answer_message(
                1,
                Name::from_str("stale.example").unwrap(),
                RecordType::A,
                vec![Record::new(
                    Name::from_str("stale.example").unwrap(),
                    300,
                    RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                )],
            )),
            inserted: Uptime::now(),
            fresh_until: Uptime::now(),
            stale_until: Uptime::now() + Duration::from_secs(60),
            original_ttl: Duration::from_secs(300),
        };

        let response = layer.build_stale(&request, &entry);
        assert_eq!(
            response.answers[0].ttl, 1,
            "0으로 설정해도 1 아래로는 내려가지 않습니다"
        );
    }

    #[test]
    fn serve_stale_refresh_serves_stale_then_refreshes() {
        /// Slow from the second call on.
        struct SlowAfterFirst {
            calls: AtomicU32,
        }
        impl Resolver for SlowAfterFirst {
            fn resolve(&self, req: &Message) -> Option<Message> {
                let c = self.calls.fetch_add(1, Ordering::SeqCst);
                if c > 0 {
                    std::thread::sleep(Duration::from_millis(80));
                }
                let q = req.questions.first().unwrap();
                let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
                m.answers.push(Record::new(
                    q.name.clone(),
                    1,
                    RData::A(Ipv4Addr::new(7, 7, 7, 7)),
                ));
                Some(m)
            }
        }
        let inner = Arc::new(SlowAfterFirst {
            calls: AtomicU32::new(0),
        });
        let layer = ServeStaleLayer::new(
            inner.clone(),
            Duration::from_secs(3600),
            1024,
            0,
            86_400,
            11,
            false,
            Some(Duration::from_millis(5)),
            false,
        );

        let r1 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
        assert!(r1.opt().is_none(), "첫 응답은 stale 아님");
        let c1 = inner.calls.load(Ordering::SeqCst);

        std::thread::sleep(Duration::from_millis(1100));

        let r2 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
        assert_eq!(r2.answers[0].ttl, 11, "serve-stale reply TTL");
        let opt = r2.opt().expect("stale 응답 OPT");
        let (code, _) = Edns::from_record(opt).unwrap().ede().expect("EDE");
        assert_eq!(
            code,
            ede_code::STALE_ANSWER,
            "client_timeout 초과 시 즉시 stale 제공"
        );
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            inner.calls.load(Ordering::SeqCst) > c1,
            "백그라운드 갱신이 inner 재호출"
        );
    }

    #[test]
    fn stale_first_answers_without_waiting_for_upstream() {
        /// Slow after the first call.
        struct SlowAfterFirst {
            calls: AtomicU32,
        }
        impl Resolver for SlowAfterFirst {
            /// Answers with a 1-second TTL.
            fn resolve(&self, req: &Message) -> Option<Message> {
                if self.calls.fetch_add(1, Ordering::SeqCst) > 0 {
                    std::thread::sleep(Duration::from_millis(500));
                }
                let q = req.questions.first().unwrap();
                let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
                m.answers.push(Record::new(
                    q.name.clone(),
                    1,
                    RData::A(Ipv4Addr::new(7, 7, 7, 7)),
                ));
                Some(m)
            }
        }
        let inner = Arc::new(SlowAfterFirst {
            calls: AtomicU32::new(0),
        });
        let layer = ServeStaleLayer::new(
            inner.clone(),
            Duration::from_secs(3600),
            1024,
            0,
            86_400,
            5,
            false,
            None,
            true,
        );
        layer.resolve(&query("y.test", RecordType::A)).unwrap();
        std::thread::sleep(Duration::from_millis(1100));

        let started = Instant::now();
        let stale = layer.resolve(&query("y.test", RecordType::A)).unwrap();
        assert!(started.elapsed() < Duration::from_millis(300));
        assert_eq!(stale.answers[0].ttl, 5);
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    /// Otherwise the refresh would touch what is gone.
    fn dropping_serve_stale_waits_for_active_refresh() {
        /// Blocks until released.
        struct BlockingRefresh {
            entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }
        impl Resolver for BlockingRefresh {
            fn resolve(&self, _req: &Message) -> Option<Message> {
                if let Some(entered) = self.entered.lock_recover().take() {
                    let _ = entered.send(());
                }
                let (released, wake) = &*self.release;
                let mut released = released.lock_recover();
                while !*released {
                    released = wake
                        .wait(released)
                        .unwrap_or_else(|error| error.into_inner());
                }
                None
            }
        }

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let layer = ServeStaleLayer::new(
            Arc::new(BlockingRefresh {
                entered: Mutex::new(Some(entered_tx)),
                release: release.clone(),
            }),
            Duration::from_secs(60),
            8,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let request = query("drop-stale.test", RecordType::A);
        let key = key(&request);
        layer.spawn_refresh(request, key);
        entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();

        let (dropped_tx, dropped_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(layer);
            let _ = dropped_tx.send(());
        });
        assert!(dropped_rx.recv_timeout(Duration::from_millis(50)).is_err());
        let (released, wake) = &*release;
        *released.lock_recover() = true;
        wake.notify_all();
        dropped_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refreshes_run_at_once_up_to_the_thread_budget() {
        crate::testing::run_alone(
            "resolver::layers::serve_stale::tests::refreshes_fill_the_thread_budget",
        );
    }

    #[cfg(unix)]
    #[test]
    /// Each refresh holds its thread until released. Runs only in the child process, where the
    /// budget is small and nothing else takes from it.
    fn refreshes_fill_the_thread_budget() {
        /// Blocks every call until released.
        struct Held {
            entered: AtomicU32,
            release: Arc<(Mutex<bool>, Condvar)>,
        }
        impl Resolver for Held {
            fn resolve(&self, _req: &Message) -> Option<Message> {
                self.entered.fetch_add(1, Ordering::SeqCst);
                let (released, wake) = &*self.release;
                let mut released = released.lock_recover();
                while !*released {
                    released = wake
                        .wait(released)
                        .unwrap_or_else(|error| error.into_inner());
                }
                None
            }
        }
        /// Releases the held calls when dropped, so that a failed assertion does not leave the
        /// layer's drop waiting on them forever.
        struct Release(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for Release {
            fn drop(&mut self) {
                let (released, wake) = &*self.0;
                *released.lock_recover() = true;
                wake.notify_all();
            }
        }
        if !crate::testing::in_child() {
            return;
        }
        crate::testing::lower_descriptor_limit();
        let budget = onetdns_core::workers::limit();
        assert!(budget > 0, "스레드 예산이 없습니다");
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let inner = Arc::new(Held {
            entered: AtomicU32::new(0),
            release: release.clone(),
        });
        let layer = ServeStaleLayer::new(
            inner.clone(),
            Duration::from_secs(60),
            8,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        // Dropped before the layer.
        let _release = Release(release);
        for index in 0..=budget {
            let request = query(&format!("held-{index}.test"), RecordType::A);
            let key = key(&request);
            layer.spawn_refresh(request, key);
        }
        crate::testing::wait_until("예산만큼의 갱신이 함께 돌지 않았다", || {
            inner.entered.load(Ordering::SeqCst) as usize == budget
        });
        assert_eq!(
            layer.inflight.lock_recover().len(),
            budget,
            "스레드가 없어 시작하지 못한 갱신이 표시를 남겼다"
        );
    }

    #[test]
    fn serve_stale_store_honors_capacity_and_keeps_used_entries() {
        let layer = ServeStaleLayer::new(
            Mock::new(1, ResponseCode::NoError.0),
            Duration::from_secs(3600),
            2,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let a = query("a.test", RecordType::A);
        let b = query("b.test", RecordType::A);
        let c = query("c.test", RecordType::A);
        let a_key = key(&a);
        let b_key = key(&b);
        let c_key = key(&c);

        layer.resolve(&a).unwrap();
        layer.resolve(&b).unwrap();
        layer.resolve(&a).unwrap();
        layer.resolve(&c).unwrap();

        assert!(layer.cached(a_key.as_slice()).is_some());
        assert!(
            layer.cached(b_key.as_slice()).is_none(),
            "다시 쓰이지 않은 b가 밀려나야 합니다"
        );
        assert!(layer.cached(c_key.as_slice()).is_some());
        assert_eq!(stored(&layer), 2);
    }

    #[test]
    /// An authority can put thousands of records in one answer, so the store charges each answer
    /// what it holds and keeps no more than its count of datagram-sized answers would.
    fn serve_stale_store_charges_what_answers_hold() {
        const RECORDS: u32 = 40;
        let cap = 64;
        let layer = ServeStaleLayer::new(
            Mock::new(1, ResponseCode::NoError.0),
            Duration::from_secs(3600),
            cap,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        for index in 0..1_024u32 {
            let request = query(&format!("n{index}.test"), RecordType::A);
            let name = request.questions[0].name.clone();
            let records = (0..RECORDS)
                .map(|host| Record::new(name.clone(), 300, RData::A(Ipv4Addr::from(host))))
                .collect();
            let answer = answer_message(request.header.id, name, RecordType::A, records);
            layer.store_answer(&request, key(&request), &answer);
        }
        // Each answer holds at least its records, whatever else it costs.
        let least = RECORDS as usize * std::mem::size_of::<Record>();
        let held = stored(&layer);
        assert!(held > 0, "예산 안에 드는 응답도 저장하지 않았습니다");
        assert!(
            held * least <= cap * crate::cache::ENTRY_ALLOWANCE,
            "무거운 응답이 예산을 넘게 남았습니다: {held}"
        );
    }

    #[test]
    fn serve_stale_fresh_cache_honors_configured_ttl_bounds() {
        let layer = ServeStaleLayer::new(
            Mock::new(1, ResponseCode::NoError.0),
            Duration::from_secs(3600),
            2,
            5,
            5,
            30,
            false,
            None,
            false,
        );
        let request = query("bounded.example", RecordType::A);
        let key = key(&request);
        let answer = answer_message(
            1,
            Name::from_str("bounded.example").unwrap(),
            RecordType::A,
            vec![Record::new(
                Name::from_str("bounded.example").unwrap(),
                300,
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            )],
        );

        layer.store_answer(&request, key.clone(), &answer);

        let mut store = layer.store.lock(key.as_slice());
        let entry = store.get(&key).expect("serve-stale 캐시 저장");
        assert_eq!(entry.original_ttl, Duration::from_secs(5));
        assert_eq!(entry.response.answers[0].ttl, 5);
        assert!(entry.fresh_until <= Uptime::now() + Duration::from_secs(5));
    }

    #[test]
    fn serve_stale_fresh_window_is_capped_by_rrsig_expiration() {
        let layer = ServeStaleLayer::new(
            Mock::new(1, ResponseCode::NoError.0),
            Duration::from_secs(3600),
            2,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let request = query("signed.example", RecordType::A);
        let key = key(&request);
        let answer = Record::new(
            Name::from_str("signed.example").unwrap(),
            3600,
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        );
        let mut response = answer_message(1, answer.name.clone(), RecordType::A, vec![answer]);
        response.header.authentic_data = true;

        layer.store_answer(&request, key.clone(), &response);
        assert!(
            stored(&layer) == 0,
            "RRSIG 없는 AD 응답은 stale/fresh 캐시에 넣지 않음"
        );

        let signature = rrsig_record_with_lifetime(&response.answers[0], 5);
        response.answers.push(signature);
        layer.store_answer(&request, key.clone(), &response);
        let entry = layer.cached(key.as_slice()).expect("서명 응답 저장");
        assert!(entry.original_ttl <= Duration::from_secs(5));
        assert!(
            entry.response.answers.iter().all(|record| record.ttl <= 5),
            "캐시 레코드 TTL도 서명 수명 이하여야 함"
        );

        response.header.authentic_data = false;
        layer.store.lock(key.as_slice()).clear();
        layer.store_answer(&request, key.clone(), &response);
        let entry = layer.cached(key.as_slice()).expect("AD=0 서명 응답 저장");
        assert!(entry.original_ttl <= Duration::from_secs(5));
        assert!(
            entry.response.answers.iter().all(|record| record.ttl <= 5),
            "AD=0이어도 stale 캐시가 RRSIG 수명을 연장하면 안 됨"
        );
    }

    #[test]
    /// Storing it would serve it when the upstream is down.
    fn serve_stale_rejects_unrelated_lame_answer() {
        struct UnrelatedAnswer {
            calls: AtomicU32,
        }
        impl Resolver for UnrelatedAnswer {
            fn resolve(&self, req: &Message) -> Option<Message> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let q = req.questions.first()?;
                let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
                response.answers.push(Record::new(
                    Name::from_str("attacker.example").unwrap(),
                    300,
                    RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                ));
                Some(response)
            }
        }

        let inner = Arc::new(UnrelatedAnswer {
            calls: AtomicU32::new(0),
        });
        let layer = ServeStaleLayer::new(
            inner.clone(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let request = query("victim.example", RecordType::A);

        layer.resolve(&request).unwrap();
        layer.resolve(&request).unwrap();
        assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
        assert_eq!(stored(&layer), 0);
    }

    #[test]
    fn serve_stale_fresh_hit_ages_and_expires_each_additional_rr() {
        struct ShortAdditional;
        impl Resolver for ShortAdditional {
            fn resolve(&self, req: &Message) -> Option<Message> {
                let q = req.questions.first()?;
                let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
                response.answers.push(Record::new(
                    q.name.clone(),
                    100,
                    RData::A(Ipv4Addr::new(192, 0, 2, 10)),
                ));
                response.additionals.push(Record::new(
                    Name::from_str("ns.victim.example").unwrap(),
                    5,
                    RData::A(Ipv4Addr::new(192, 0, 2, 53)),
                ));
                Some(response)
            }
        }

        let layer = ServeStaleLayer::new(
            Arc::new(ShortAdditional),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let request = query("victim.example", RecordType::A);
        let key = key(&request);
        layer.resolve(&request).unwrap();

        layer
            .store
            .lock(key.as_slice())
            .get_mut(&key)
            .unwrap()
            .inserted = Uptime::now() - Duration::from_secs(2);
        let aged = layer.resolve(&request).unwrap();
        assert_eq!(aged.additionals[0].ttl, 3);
        assert!(aged.answers[0].ttl <= 98);

        layer
            .store
            .lock(key.as_slice())
            .get_mut(&key)
            .unwrap()
            .inserted = Uptime::now() - Duration::from_secs(6);
        let expired = layer.resolve(&request).unwrap();
        assert!(expired.additionals.is_empty());
        assert!(expired.answers[0].ttl <= 94);
    }

    #[test]
    fn serve_stale_does_not_resurrect_expired_additional_records() {
        let layer = ServeStaleLayer::new(
            Mock::new(1, ResponseCode::ServFail.0),
            Duration::from_secs(60),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let request = query("victim.example", RecordType::A);
        let mut response = answer_message(
            request.header.id,
            request.questions[0].name.clone(),
            RecordType::A,
            vec![Record::new(
                request.questions[0].name.clone(),
                100,
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            )],
        );
        response.additionals.push(Record::new(
            Name::from_str("ns.victim.example").unwrap(),
            1,
            RData::A(Ipv4Addr::new(192, 0, 2, 53)),
        ));
        let entry = StaleEntry {
            response: Arc::new(response),
            inserted: Uptime::now(),
            fresh_until: Uptime::now(),
            stale_until: Uptime::now() + Duration::from_secs(60),
            original_ttl: Duration::from_secs(100),
        };

        let stale = layer.build_stale(&request, &entry);
        assert_eq!(stale.answers[0].ttl, 30);
        assert!(
            !stale.additionals.iter().any(|record| {
                record.rtype == RecordType::A
                    && record
                        .name
                        .eq_ignore_case(&Name::from_str("ns.victim.example").unwrap())
            }),
            "개별 TTL 1초와 stale 구간 60초를 모두 지난 glue는 되살리면 안 됩니다"
        );
    }

    #[test]
    /// Resetting the stale window revives the main answer, not a much shorter additional record.
    fn serve_stale_ttl_reset_preserves_per_record_ttl_offsets() {
        let layer = ServeStaleLayer::new(
            Mock::new(1, ResponseCode::ServFail.0),
            Duration::from_secs(60),
            16,
            0,
            86_400,
            30,
            true,
            None,
            false,
        );
        let request = query("reset.example", RecordType::A);
        let mut response = answer_message(
            request.header.id,
            request.questions[0].name.clone(),
            RecordType::A,
            vec![Record::new(
                request.questions[0].name.clone(),
                100,
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            )],
        );
        response.additionals.push(Record::new(
            Name::from_str("ns.reset.example").unwrap(),
            1,
            RData::A(Ipv4Addr::new(192, 0, 2, 53)),
        ));
        let entry = StaleEntry {
            response: Arc::new(response),
            inserted: Uptime::now(),
            fresh_until: Uptime::now(),
            stale_until: Uptime::now() + Duration::from_secs(60),
            original_ttl: Duration::from_secs(100),
        };

        let stale = layer.build_stale(&request, &entry);
        assert_eq!(stale.answers.len(), 1, "재설정한 주 답의 stale 구간은 유지");
        assert!(
            !stale
                .additionals
                .iter()
                .any(|record| record.rtype == RecordType::A),
            "주 답보다 99초 짧은 glue까지 전역 창으로 되살리면 안 됩니다"
        );
    }

    #[test]
    fn serve_stale_accepts_cname_chain_with_terminal_rrset() {
        struct AliasAnswer {
            calls: AtomicU32,
        }
        impl Resolver for AliasAnswer {
            fn resolve(&self, req: &Message) -> Option<Message> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let q = req.questions.first()?;
                let target = Name::from_str("target.example").unwrap();
                let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
                response.answers.push(Record::new(
                    q.name.clone(),
                    100,
                    RData::Cname(target.clone()),
                ));
                response.answers.push(Record::new(
                    target,
                    100,
                    RData::A(Ipv4Addr::new(192, 0, 2, 20)),
                ));
                Some(response)
            }
        }

        let inner = Arc::new(AliasAnswer {
            calls: AtomicU32::new(0),
        });
        let layer = ServeStaleLayer::new(
            inner.clone(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let request = query("alias.example", RecordType::A);

        assert_eq!(layer.resolve(&request).unwrap().answers.len(), 2);
        assert_eq!(layer.resolve(&request).unwrap().answers.len(), 2);
        assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn oversized_semantic_key_bypasses_stale_state_without_dropping_query() {
        let inner = Mock::new(60, ResponseCode::NoError.0);
        let layer = ServeStaleLayer::new(
            inner.clone(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let mut request = query("large.example", RecordType::A);
        let mut option = 65_001u16.to_be_bytes().to_vec();
        option.extend_from_slice(&(MAX_CACHED_REQUEST_WIRE as u16).to_be_bytes());
        option.resize(4 + MAX_CACHED_REQUEST_WIRE, 0);
        request.additionals.push(Record::new(
            Name::root(),
            0,
            RData::Unknown(RecordType::OPT.0, option),
        ));

        assert!(NormalizedRequestKey::from_request(&request).is_none());
        assert!(layer.resolve(&request).is_some());
        assert!(layer.resolve(&request).is_some());
        assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
        assert_eq!(stored(&layer), 0);
    }

    #[test]
    fn non_query_envelope_bypasses_semantic_state() {
        let inner = Mock::new(60, ResponseCode::NoError.0);
        let layer = ServeStaleLayer::new(
            inner.clone(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        );
        let mut request = query("envelope.example", RecordType::A);
        request.authorities.push(soa_record("example"));

        assert!(NormalizedRequestKey::from_request(&request).is_none());
        assert!(layer.resolve(&request).is_some());
        assert!(layer.resolve(&request).is_some());
        assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
        assert_eq!(stored(&layer), 0);
    }

    /// Stores a stale answer of 192.0.2.1 for `request`.
    fn put_stale(layer: &ServeStaleLayer, request: &Message) {
        let name = request.questions[0].name.clone();
        let now = Uptime::now();
        let entry = StaleEntry {
            response: Arc::new(answer_message(
                1,
                name.clone(),
                RecordType::A,
                vec![Record::new(
                    name,
                    300,
                    RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                )],
            )),
            inserted: now,
            fresh_until: now,
            stale_until: now + Duration::from_secs(60),
            original_ttl: Duration::from_secs(300),
        };
        let bytes = key(request).as_slice().len() + entry.footprint();
        layer
            .store
            .lock(key(request).as_slice())
            .put_weighted(key(request), entry, bytes);
    }

    /// Answers SERVFAIL, as the response cache does while it remembers a failure.
    struct RemembersFailure;

    impl Resolver for RemembersFailure {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let q = req.questions.first().unwrap();
            let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            response.header.rcode = ResponseCode::ServFail.0;
            Some(response)
        }
    }

    #[test]
    fn a_remembered_failure_gets_the_stale_answer_with_or_without_a_deadline() {
        for client_timeout in [None, Some(Duration::from_secs(5))] {
            let layer = ServeStaleLayer::new(
                Arc::new(RemembersFailure),
                Duration::from_secs(3600),
                16,
                0,
                86_400,
                30,
                false,
                client_timeout,
                false,
            );
            let request = query("failed.example", RecordType::A);
            put_stale(&layer, &request);

            let response = layer.resolve(&request).unwrap();
            assert!(
                matches!(&response.answers[..],
                    [a] if a.rdata == RData::A(Ipv4Addr::new(192, 0, 2, 1))),
                "client_timeout={client_timeout:?}: 기억한 실패의 SERVFAIL 대신 오래된 답을 내야 합니다: \
                 {response:?}"
            );
        }
    }

    /// Hands up its answer with the rule of a name server it met.
    struct Ruled;

    impl Resolver for Ruled {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            None
        }

        fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
            let q = req.questions.first().unwrap();
            let answer = Record::new(q.name.clone(), 300, RData::A(Ipv4Addr::new(192, 0, 2, 80)));
            let response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![answer]);
            ResolveOutcome::NsRule(response, FilterVerdict::Drop)
        }
    }

    #[test]
    /// The stale answer came before the rule; served in place of the new answer, it would skip
    /// the rule.
    fn an_answer_with_a_nameserver_rule_removes_the_stale_answer_and_is_not_kept() {
        for (client_timeout, stale_first) in [
            (None, false),
            (Some(Duration::from_secs(5)), false),
            (None, true),
        ] {
            let layer = ServeStaleLayer::new(
                Arc::new(Ruled),
                Duration::from_secs(3600),
                16,
                0,
                86_400,
                30,
                false,
                client_timeout,
                stale_first,
            );
            let request = query("ruled.example", RecordType::A);
            put_stale(&layer, &request);

            let outcome = layer.resolve_outcome(&request);
            let case = format!("client_timeout={client_timeout:?}, stale_first={stale_first}");
            if stale_first {
                assert!(matches!(outcome, ResolveOutcome::Response(_)), "{case}");
                let deadline = Instant::now() + Duration::from_secs(3);
                while stored(&layer) != 0 && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            } else {
                assert!(
                    matches!(outcome, ResolveOutcome::NsRule(..)),
                    "{case}: 규칙이 붙은 답은 오래된 답 대신 그대로 올라가야 합니다"
                );
            }
            assert_eq!(
                stored(&layer),
                0,
                "{case}: 규칙을 만난 이름의 오래된 답은 지우고 새 답도 두지 않아야 합니다"
            );
        }
    }
}
