//! Queries in flight: identical ones wait for the one that went upstream.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use onetdns_core::{Hashed, HashedMap, MutexExt, Sharded};
use onetdns_proto::Message;

use super::key::FlightKey;
use crate::native::ResolveFailure;

/// Followers still waiting after this answer SERVFAIL.
pub(super) const CLIENT_FLIGHT_TIMEOUT: Duration = Duration::from_secs(15);
/// Past it, queries go upstream without coalescing.
pub(super) const MAX_CLIENT_FLIGHTS: usize = 4_096;

type Outcome = Result<Message, ResolveFailure>;

/// Every flight, found by its key.
pub(super) struct FlightTable {
    shards: Sharded<Flights>,
}

struct Flights {
    /// This shard's part of `MAX_CLIENT_FLIGHTS`.
    cap: usize,
    map: HashedMap<FlightKey, Arc<Flight>>,
}

/// A resolution in flight.
struct Flight {
    result: Mutex<Option<Outcome>>,
    ready: Condvar,
    followers: AtomicUsize,
    leader: ThreadId,
}

/// How a query takes part in the flight for its key.
pub(super) enum Joined<'a> {
    /// Goes upstream and shares the result.
    Leader(FlightLeader<'a>),
    /// Waits for the leader's result.
    Follower(Follower),
    /// Goes upstream without sharing: the table is full, or this thread leads the flight and would
    /// wait on itself.
    Alone,
}

impl FlightTable {
    pub(super) fn new() -> Self {
        Self {
            shards: Sharded::new(MAX_CLIENT_FLIGHTS, |cap| Flights {
                cap,
                map: HashedMap::default(),
            }),
        }
    }

    pub(super) fn join(&self, key: FlightKey) -> Joined<'_> {
        let key = self.shards.hashed(key);
        let mut flights = self.shards.lock_for(&key);
        if let Some(flight) = flights.map.get(&key) {
            if flight.leader == std::thread::current().id() {
                return Joined::Alone;
            }
            flight.followers.fetch_add(1, Ordering::SeqCst);
            return Joined::Follower(Follower(flight.clone()));
        }
        if flights.map.len() >= flights.cap {
            return Joined::Alone;
        }
        let flight = Arc::new(Flight {
            result: Mutex::new(None),
            ready: Condvar::new(),
            followers: AtomicUsize::new(0),
            leader: std::thread::current().id(),
        });
        flights.map.insert(key.clone(), flight.clone());
        Joined::Leader(FlightLeader {
            key,
            flight,
            shards: &self.shards,
            finished: false,
        })
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.shards.each().map(|flights| flights.map.len()).sum()
    }

    /// Leads distinct flights until every shard is full.
    #[cfg(test)]
    pub(super) fn fill(&self) -> Vec<FlightLeader<'_>> {
        let mut leaders = Vec::with_capacity(MAX_CLIENT_FLIGHTS);
        let mut index = 0usize;
        while leaders.len() < MAX_CLIENT_FLIGHTS {
            let key = FlightKey::from_normalized_bytes(Box::new(index.to_be_bytes()));
            if let Joined::Leader(leader) = self.join(key) {
                leaders.push(leader);
            }
            index += 1;
        }
        leaders
    }
}

/// Dropped without a result, it fails the flight; its followers would otherwise wait until the
/// deadline.
pub(super) struct FlightLeader<'a> {
    key: Hashed<FlightKey>,
    flight: Arc<Flight>,
    shards: &'a Sharded<Flights>,
    finished: bool,
}

impl FlightLeader<'_> {
    pub(super) fn key(&self) -> &FlightKey {
        self.key.key()
    }

    pub(super) fn finish(mut self, result: &Outcome) {
        self.land(result);
        self.finished = true;
    }

    /// Copies the result only for followers. Followers join through the table, so none can join
    /// once the flight has left it.
    fn land(&self, result: &Outcome) {
        self.shards.lock_for(&self.key).map.remove(&self.key);
        if self.flight.followers.load(Ordering::SeqCst) > 0 {
            *self.flight.result.lock_recover() = Some(result.clone());
            self.flight.ready.notify_all();
        }
    }
}

impl Drop for FlightLeader<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.land(&Err(ResolveFailure::Permanent(None)));
        }
    }
}

/// Counted by its flight until dropped.
pub(super) struct Follower(Arc<Flight>);

impl Follower {
    /// None past the deadline.
    pub(super) fn wait(self, timeout: Duration) -> Option<Outcome> {
        let result = self.0.result.lock_recover();
        let (result, _) = self
            .0
            .ready
            .wait_timeout_while(result, timeout, |result| result.is_none())
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        result.clone()
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        self.0.followers.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FlightKey {
        FlightKey::from_normalized_bytes(Box::new([7]))
    }

    fn lead(table: &FlightTable) -> FlightLeader<'_> {
        match table.join(key()) {
            Joined::Leader(leader) => leader,
            _ => panic!("첫 질의는 리더여야 합니다"),
        }
    }

    /// From another thread, since the leader's own thread goes alone.
    fn follow(table: &FlightTable) -> Follower {
        std::thread::scope(|scope| scope.spawn(|| follower(table)).join().unwrap())
    }

    fn follower(table: &FlightTable) -> Follower {
        match table.join(key()) {
            Joined::Follower(follower) => follower,
            _ => panic!("다른 스레드의 같은 질의는 팔로워여야 합니다"),
        }
    }

    fn id(result: Option<Outcome>) -> Option<u16> {
        Some(result?.ok()?.header.id)
    }

    #[test]
    fn a_waiting_follower_is_woken_with_the_leaders_result() {
        let table = FlightTable::new();
        let leader = lead(&table);
        let (joined, on_join) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                let waiter = follower(&table);
                joined.send(()).unwrap();
                waiter.wait(Duration::from_secs(5))
            });
            on_join.recv().unwrap();
            std::thread::sleep(Duration::from_millis(50));
            let mut answer = Message::default();
            answer.header.id = 0x3131;
            leader.finish(&Ok(answer));
            assert_eq!(id(waiting.join().unwrap()), Some(0x3131));
        });
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn a_full_table_sends_new_queries_alone() {
        let table = FlightTable::new();
        let _leaders = table.fill();
        assert!(matches!(table.join(key()), Joined::Alone));
        assert_eq!(table.len(), MAX_CLIENT_FLIGHTS);
    }

    #[test]
    fn a_follower_gives_up_at_its_deadline() {
        let table = FlightTable::new();
        let _leader = lead(&table);
        assert!(follow(&table).wait(Duration::from_millis(20)).is_none());
    }

    /// A panic while resolving must not leave the followers waiting.
    #[test]
    fn a_leader_dropped_without_a_result_fails_its_followers() {
        let table = FlightTable::new();
        let leader = lead(&table);
        let follower = follow(&table);
        drop(leader);
        assert!(matches!(
            follower.wait(Duration::ZERO),
            Some(Err(ResolveFailure::Permanent(None)))
        ));
        assert_eq!(table.len(), 0);
    }
}
