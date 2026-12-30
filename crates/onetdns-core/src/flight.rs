//! Requests in flight: identical ones wait for the one that went out and share its result.

use std::hash::Hash;
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use crate::{Hashed, HashedMap, MutexExt, Sharded};

/// Every flight, found by its key. It has no limit of its own: each flight's leader holds a thread
/// or a socket until it lands, so the limits on those bound it.
pub struct FlightTable<K, V> {
    shards: Sharded<HashedMap<K, Arc<Flight<V>>>>,
    /// What followers get from a leader that ends without a result, as one that panics does.
    abandoned: fn() -> V,
}

struct Flight<V> {
    result: Mutex<Option<V>>,
    landed: Condvar,
    /// So a flight no one follows copies no result.
    followers: AtomicUsize,
    /// The thread that makes the request, if it can come back with the same key.
    leader: Option<ThreadId>,
    started: Instant,
}

impl<V> Flight<V> {
    fn new(leader: Option<ThreadId>) -> Self {
        Self {
            result: Mutex::new(None),
            landed: Condvar::new(),
            followers: AtomicUsize::new(0),
            leader,
            started: Instant::now(),
        }
    }
}

/// How a request takes part in the flight for its key.
pub enum Joined<'a, K: Eq, V> {
    /// Makes the request and shares the result.
    Leader(FlightLeader<'a, K, V>),
    /// Waits for the leader's result.
    Follower(Follower<V>),
    /// Makes the request without sharing: this thread leads the flight and would wait on itself.
    Alone,
}

impl<K: Hash + Eq + Clone, V> FlightTable<K, V> {
    pub fn new(abandoned: fn() -> V) -> Self {
        Self {
            shards: Sharded::per_core(HashedMap::default),
            abandoned,
        }
    }

    pub fn join(&self, key: K) -> Joined<'_, K, V> {
        let key = self.shards.hashed(key);
        let me = Some(std::thread::current().id());
        let mut flights = self.shards.lock_for(&key);
        if let Some(flight) = flights.get(&key) {
            if flight.leader == me {
                return Joined::Alone;
            }
            return Joined::Follower(Follower::of(flight));
        }
        let flight = Arc::new(Flight::new(me));
        flights.insert(key.clone(), flight.clone());
        Joined::Leader(FlightLeader::of(TableRef::Borrowed(self), key, flight))
    }

    /// Follows the flight for `key`. The first to follow also gets its leader, to hand to another
    /// thread that makes the request; that thread must not follow the same key.
    pub fn follow(self: &Arc<Self>, key: K) -> (Follower<V>, Option<FlightLeader<'static, K, V>>)
    where
        K: 'static,
        V: 'static,
    {
        let key = self.shards.hashed(key);
        let mut flights = self.shards.lock_for(&key);
        if let Some(flight) = flights.get(&key) {
            return (Follower::of(flight), None);
        }
        let flight = Arc::new(Flight::new(None));
        flights.insert(key.clone(), flight.clone());
        let follower = Follower::of(&flight);
        let table = TableRef::Shared(self.clone());
        (follower, Some(FlightLeader::of(table, key, flight)))
    }

    pub fn in_flight(&self) -> usize {
        self.shards.each().map(|flights| flights.len()).sum()
    }

    /// Whether a request follows a flight whose key `matches`.
    pub fn is_followed(&self, matches: impl Fn(&K) -> bool) -> bool {
        self.shards.each().any(|flights| {
            flights.iter().any(|(key, flight)| {
                matches(key.key()) && flight.followers.load(Ordering::SeqCst) > 0
            })
        })
    }
}

/// How a leader reaches its table: on the thread that joined, or from the thread it was handed to.
enum TableRef<'a, K, V> {
    Borrowed(&'a FlightTable<K, V>),
    Shared(Arc<FlightTable<K, V>>),
}

impl<K, V> Deref for TableRef<'_, K, V> {
    type Target = FlightTable<K, V>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(table) => table,
            Self::Shared(table) => table,
        }
    }
}

/// Dropped without a result, it hands its followers the table's `abandoned` value.
pub struct FlightLeader<'a, K: Eq, V> {
    table: TableRef<'a, K, V>,
    key: Hashed<K>,
    flight: Arc<Flight<V>>,
    landed: bool,
}

impl<'a, K: Eq, V> FlightLeader<'a, K, V> {
    /// The flight is in the table.
    fn of(table: TableRef<'a, K, V>, key: Hashed<K>, flight: Arc<Flight<V>>) -> Self {
        Self {
            table,
            key,
            flight,
            landed: false,
        }
    }

    pub fn key(&self) -> &K {
        self.key.key()
    }

    /// Makes the result only for followers. They join through the table, under the shard lock, so
    /// none can join once the flight has left it.
    fn land(&mut self, result: impl FnOnce() -> V) {
        self.landed = true;
        self.table.shards.lock_for(&self.key).remove(&self.key);
        if self.flight.followers.load(Ordering::SeqCst) == 0 {
            return;
        }
        *self.flight.result.lock_recover() = Some(result());
        self.flight.landed.notify_all();
    }
}

impl<K: Eq, V: Clone> FlightLeader<'_, K, V> {
    pub fn finish(mut self, result: &V) {
        self.land(|| result.clone());
    }
}

impl<K: Eq, V> Drop for FlightLeader<'_, K, V> {
    fn drop(&mut self) {
        if !self.landed {
            let abandoned = self.table.abandoned;
            self.land(abandoned);
        }
    }
}

/// Counted by its flight until dropped.
pub struct Follower<V> {
    flight: Arc<Flight<V>>,
}

impl<V> Follower<V> {
    /// Call with the flight's shard locked, so its leader sees this follower when it lands.
    fn of(flight: &Arc<Flight<V>>) -> Self {
        flight.followers.fetch_add(1, Ordering::SeqCst);
        Self {
            flight: flight.clone(),
        }
    }
}

impl<V: Clone> Follower<V> {
    /// None past `timeout`.
    pub fn wait(&self, timeout: Duration) -> Option<V> {
        let result = self.flight.result.lock_recover();
        let (result, _) = self
            .flight
            .landed
            .wait_timeout_while(result, timeout, |result| result.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        result.clone()
    }

    /// None once the flight is older than `age`, so all its followers give up together.
    pub fn wait_until_age(&self, age: Duration) -> Option<V> {
        self.wait(age.saturating_sub(self.flight.started.elapsed()))
    }

    /// Waits however long the leader takes.
    pub fn land(self) -> V {
        let mut landed = self.flight.result.lock_recover();
        loop {
            if let Some(result) = &*landed {
                return result.clone();
            }
            landed = self
                .flight
                .landed
                .wait(landed)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl<V> Drop for Follower<V> {
    fn drop(&mut self) {
        self.flight.followers.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
#[path = "../tests/unit/flight.rs"]
mod tests;
