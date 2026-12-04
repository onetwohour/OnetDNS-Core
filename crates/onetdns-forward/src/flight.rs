//! Single-flight for authority queries: one exchange per question and server, which later callers
//! join instead of sending their own.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::{Hashed, HashedMap, Sharded};
use onetdns_proto::{Message, Name};

use crate::authority::AuthorityTransport;
use crate::deadline::deadline_after;
use crate::ForwardError;

/// Single-flight key: destination server, transport, and normalized query wire, with the
/// transaction ID cleared and, when configured, the question name's case folded. Otherwise the same
/// query would get a new key every time and single-flight would group nothing. The transport is
/// part of it so a plaintext retry does not wait on the encrypted exchange it falls back from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct AuthorityQueryKey {
    server: SocketAddr,

    transport: AuthorityTransport,

    normalized_wire: Arc<[u8]>,
}

impl AuthorityQueryKey {
    /// From the encoded query, falling back to the message; None when the query is not grouped.
    pub(crate) fn for_flight(
        server: SocketAddr,
        transport: AuthorityTransport,
        wire: &[u8],
        request: &Message,
        normalize_question_case: bool,
    ) -> Option<Hashed<Self>> {
        let key = Self::from_wire(server, transport, wire, normalize_question_case)
            .or_else(|| Self::from_request(server, transport, request, normalize_question_case))?;
        Some(authority_flights().hashed(key))
    }

    /// `normalize_question_case` folds case for 0x20 encoding. None when the key material exceeds
    /// the limit; that query is not grouped.
    fn from_wire(
        server: SocketAddr,
        transport: AuthorityTransport,
        wire: &[u8],
        normalize_question_case: bool,
    ) -> Option<Self> {
        if wire.len() < 12 || wire.len() > MAX_AUTHORITY_FLIGHT_KEY_BYTES {
            return None;
        }
        if wire[4] != 0 || wire[5] != 1 {
            return None;
        }
        let mut normalized_wire: Arc<[u8]> = wire.into();
        let normalized = Arc::get_mut(&mut normalized_wire)?;
        normalized[0] = 0;
        normalized[1] = 0;
        if normalize_question_case {
            let mut i = 12;
            loop {
                let len = usize::from(*normalized.get(i)?);
                if len == 0 {
                    break;
                }

                if len & 0xC0 != 0 {
                    return None;
                }
                let end = i + 1 + len;
                for b in normalized.get_mut(i + 1..end)? {
                    b.make_ascii_lowercase();
                }
                i = end;
            }
        }
        Some(Self {
            server,
            transport,
            normalized_wire,
        })
    }

    fn from_request(
        server: SocketAddr,
        transport: AuthorityTransport,
        request: &Message,
        normalize_question_case: bool,
    ) -> Option<Self> {
        request.questions.first()?;
        let mut normalized = request.clone();
        normalized.header.id = 0;
        if normalize_question_case {
            for question in &mut normalized.questions {
                let labels = question
                    .name
                    .labels()
                    .iter()
                    .map(|label| label.iter().map(u8::to_ascii_lowercase).collect())
                    .collect();
                question.name = Name::from_labels(labels).ok()?;
            }
        }
        let normalized_wire = normalized.try_encode().ok()?;
        if normalized_wire.len() > MAX_AUTHORITY_FLIGHT_KEY_BYTES {
            return None;
        }
        Some(Self {
            server,
            transport,
            normalized_wire: normalized_wire.into(),
        })
    }
}

/// One upstream exchange in progress; later requests for the same query wait on it. Sending each
/// concurrent request for a name upstream would pass this server's load straight to the upstream
/// when the cache is cold, so one goes out and the result is shared.
pub(crate) struct AuthorityFlight {
    state: Mutex<FlightState>,
    ready: Condvar,

    /// No notify when 0.
    waiters: AtomicUsize,

    /// So the leader never waits on itself.
    leader_thread: std::thread::ThreadId,
}

#[derive(Default)]
struct FlightState {
    result: Option<Result<Message, ForwardError>>,

    /// Wake sockets of threads waiting without blocking; see `AuthorityQuery`.
    wakes: Vec<SocketAddr>,
}

/// Threads one flight wakes at most; past it a thread sends its own query.
const MAX_FLIGHT_WAKES: usize = 64;

impl AuthorityFlight {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(FlightState::default()),
            ready: Condvar::new(),
            waiters: AtomicUsize::new(0),
            leader_thread: std::thread::current().id(),
        }
    }

    /// Gives up after `timeout`, so a stalled leader does not stall its followers.
    pub(crate) fn wait(&self, timeout: Duration) -> Result<Message, ForwardError> {
        let deadline = deadline_after(timeout);
        let mut state = self.lock();
        loop {
            if let Some(completed) = state.result.as_ref() {
                return completed.clone();
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ForwardError::Timeout);
            }
            let (next, wait) = self
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if wait.timed_out() && state.result.is_none() {
                return Err(ForwardError::Timeout);
            }
        }
    }

    pub(crate) fn complete(&self, result: Result<Message, ForwardError>) {
        let wakes = {
            let mut state = self.lock();
            state.result = Some(result);
            std::mem::take(&mut state.wakes)
        };
        if self.has_waiters() {
            self.ready.notify_all();
        }
        for wake in wakes {
            onetdns_core::poll::ring(wake);
        }
    }

    pub(crate) fn result(&self) -> Option<Result<Message, ForwardError>> {
        self.lock().result.clone()
    }

    /// Has `wake` rung on completion. False only when too many threads already watch.
    pub(crate) fn watch(&self, wake: SocketAddr) -> bool {
        let mut state = self.lock();
        if state.result.is_some() {
            return true;
        }
        if state.wakes.len() >= MAX_FLIGHT_WAKES {
            return false;
        }
        state.wakes.push(wake);
        true
    }

    pub(crate) fn unwatch(&self, wake: SocketAddr) {
        self.lock().wakes.retain(|watching| *watching != wake);
    }

    /// A query that joined stops waiting on this flight.
    pub(crate) fn stop_waiting(&self) {
        self.waiters.fetch_sub(1, Ordering::SeqCst);
    }

    pub(crate) fn has_waiters(&self) -> bool {
        self.waiters.load(Ordering::SeqCst) > 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FlightState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Ends a flight this thread led and hands its result to whoever joined it.
pub(crate) fn settle_authority_flight(
    key: &Hashed<AuthorityQueryKey>,
    flight: &AuthorityFlight,
    result: &Result<Message, ForwardError>,
) {
    close_authority_flight(key);
    if flight.has_waiters() {
        flight.complete(result.clone());
    }
}

static AUTHORITY_FLIGHTS: OnceLock<Sharded<AuthorityFlights>> = OnceLock::new();
/// Past this, new queries go out ungrouped.
const MAX_AUTHORITY_FLIGHTS: usize = 1024;

/// Keeps large queries from bloating the key map.
const MAX_AUTHORITY_FLIGHT_KEY_BYTES: usize = 4_096;

/// One shard of the authority queries in flight.
struct AuthorityFlights {
    /// This shard's part of `MAX_AUTHORITY_FLIGHTS`.
    cap: usize,
    map: HashedMap<AuthorityQueryKey, Arc<AuthorityFlight>>,
}

impl AuthorityFlights {
    /// Returns whether this request leads; the leader sends upstream and fills the result, others
    /// wait.
    fn acquire(&mut self, key: &Hashed<AuthorityQueryKey>) -> Option<(Arc<AuthorityFlight>, bool)> {
        if let Some(existing) = self.map.get(key) {
            if existing.leader_thread == std::thread::current().id() {
                return None;
            }
            existing.waiters.fetch_add(1, Ordering::SeqCst);
            return Some((existing.clone(), false));
        }
        if self.map.len() >= self.cap {
            return None;
        }
        let flight = Arc::new(AuthorityFlight::new());
        self.map.insert(key.clone(), flight.clone());
        Some((flight, true))
    }
}

fn authority_flights() -> &'static Sharded<AuthorityFlights> {
    AUTHORITY_FLIGHTS.get_or_init(|| {
        Sharded::new(MAX_AUTHORITY_FLIGHTS, |cap| AuthorityFlights {
            cap,
            map: HashedMap::default(),
        })
    })
}

/// `AuthorityFlights::acquire` on the shard that holds `key`.
pub(crate) fn acquire_authority_flight(
    key: &Hashed<AuthorityQueryKey>,
) -> Option<(Arc<AuthorityFlight>, bool)> {
    authority_flights().lock_for(key).acquire(key)
}

/// Stops later queries from joining the flight for `key`.
pub(crate) fn close_authority_flight(key: &Hashed<AuthorityQueryKey>) {
    authority_flights().lock_for(key).map.remove(key);
}

/// Whether a query is waiting on a flight to `server`.
#[cfg(test)]
pub(crate) fn flight_has_waiters(server: SocketAddr) -> bool {
    authority_flights().each().any(|shard| {
        shard
            .map
            .iter()
            .any(|(key, flight)| key.key().server == server && flight.has_waiters())
    })
}

#[cfg(test)]
mod tests;
