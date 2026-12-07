//! Queries in flight: identical ones wait for the one that went upstream.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::{Hashed, HashedMap, MutexExt, Sharded};
use onetdns_proto::Message;

use super::key::FlightKey;
use crate::native::ResolveFailure;

/// Followers still waiting after this answer SERVFAIL.
pub(super) const CLIENT_FLIGHT_TIMEOUT: Duration = Duration::from_secs(15);
/// Past it, queries go upstream without coalescing.
pub(super) const MAX_CLIENT_FLIGHTS: usize = 4_096;

/// A resolution in flight, with the result its followers wait for.
pub(super) struct ClientFlight {
    result: Mutex<Option<Result<Message, ResolveFailure>>>,
    ready: Condvar,

    /// Followers waiting on the condvar; at 0, `complete` skips the notify. Changed only inside
    /// `wait`, and incremented under the result lock, so a follower arriving after `complete` read
    /// 0 sees the result before sleeping.
    waiters: std::sync::atomic::AtomicUsize,

    /// So the leader never waits on its own flight.
    pub(super) leader_thread: std::thread::ThreadId,
}

/// One shard of the queries in flight.
pub(super) struct Flights {
    /// This shard's part of `MAX_CLIENT_FLIGHTS`.
    pub(super) cap: usize,
    pub(super) map: HashedMap<FlightKey, Arc<ClientFlight>>,
}

/// Wakes the followers even when the leader returns without a result.
pub(super) struct FlightLeaderGuard<'a> {
    pub(super) key: Hashed<FlightKey>,
    pub(super) flight: Arc<ClientFlight>,
    pub(super) flights: &'a Sharded<Flights>,
    pub(super) finished: bool,
}

impl FlightLeaderGuard<'_> {
    /// Publishes the result and removes the flight from the table.
    pub(super) fn finish(&mut self, result: Result<Message, ResolveFailure>) {
        self.flight.complete(result);
        self.flights.lock_for(&self.key).map.remove(&self.key);
        self.finished = true;
    }
}

impl Drop for FlightLeaderGuard<'_> {
    /// Otherwise followers would stall until the deadline.
    fn drop(&mut self) {
        if !self.finished {
            self.flight.complete(Err(ResolveFailure::Permanent(None)));
            self.flights.lock_for(&self.key).map.remove(&self.key);
        }
    }
}

impl ClientFlight {
    /// With the current thread as leader.
    pub(super) fn new() -> Self {
        Self {
            result: Mutex::new(None),
            ready: Condvar::new(),
            waiters: std::sync::atomic::AtomicUsize::new(0),
            leader_thread: std::thread::current().id(),
        }
    }

    /// None past the deadline.
    pub(super) fn wait(&self, timeout: Duration) -> Option<Result<Message, ResolveFailure>> {
        /// Restores the waiter count on every return path.
        struct Waiting<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let deadline = Instant::now() + timeout;
        let mut result = self.result.lock_recover();
        self.waiters
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _waiting = Waiting(&self.waiters);
        while result.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (guard, timed) = self
                .ready
                .wait_timeout(result, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            result = guard;
            if timed.timed_out() && result.is_none() {
                return None;
            }
        }
        Some(
            result
                .as_ref()
                .expect("Client request completion was checked above")
                .clone(),
        )
    }

    /// Skips the notify with no waiters, since it would still be a system call.
    fn complete(&self, result: Result<Message, ResolveFailure>) {
        *self.result.lock_recover() = Some(result);

        if self.waiters.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            self.ready.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn waiting_follower_is_woken_and_late_caller_sees_result() {
        let flight = Arc::new(ClientFlight::new());
        let follower_flight = flight.clone();

        let follower = std::thread::spawn(move || {
            follower_flight
                .wait(Duration::from_secs(5))
                .expect("리더 완료로 깨어나야")
                .expect("응답이 실려야")
                .header
                .id
        });

        std::thread::sleep(Duration::from_millis(150));
        let mut answer = Message::default();
        answer.header.id = 0x3131;
        flight.complete(Ok(answer));
        assert_eq!(follower.join().expect("팔로워 스레드"), 0x3131);
        assert_eq!(
            flight.waiters.load(Ordering::SeqCst),
            0,
            "깨어나 돌아간 대기자가 수에 남음"
        );

        let quiet = ClientFlight::new();
        let mut late = Message::default();
        late.header.id = 0x6161;
        quiet.complete(Ok(late));
        assert_eq!(quiet.waiters.load(Ordering::SeqCst), 0);
        assert_eq!(
            quiet
                .wait(Duration::from_millis(50))
                .expect("즉시 관측")
                .expect("응답")
                .header
                .id,
            0x6161
        );
    }
}
