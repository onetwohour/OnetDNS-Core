use std::borrow::Borrow;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::bounded_map::Prehashed;
use crate::poll::Mailbox;
use crate::{Hashed, MutexExt, Sharded};

/// Bounded by the threads and sockets that the leaders hold.
pub struct FlightTable<K, V> {
    shards: Sharded<Flights<K, V>>,
    /// For followers of a leader that ends without a result, as one that panics does.
    abandoned: fn() -> V,
}

type Flights<K, V> = HashSet<InFlight<K, V>, Prehashed>;

struct InFlight<K, V>(Arc<Flight<K, V>>);

impl<K, V> Borrow<Hashed<K>> for InFlight<K, V> {
    fn borrow(&self) -> &Hashed<K> {
        &self.0.key
    }
}

impl<K, V> Hash for InFlight<K, V> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.key.hash(state);
    }
}

impl<K: Eq, V> PartialEq for InFlight<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.0.key == other.0.key
    }
}

impl<K: Eq, V> Eq for InFlight<K, V> {}

struct Flight<K, V> {
    key: Hashed<K>,
    state: Mutex<State<V>>,
    landed: Condvar,
    /// So a flight no one follows copies no result.
    followers: AtomicUsize,
    started: Instant,
}

struct State<V> {
    result: Option<V>,
    notify: Vec<(Arc<Mailbox>, u64)>,
}

impl<K, V> Flight<K, V> {
    fn new(key: Hashed<K>) -> Self {
        Self {
            key,
            state: Mutex::new(State {
                result: None,
                notify: Vec::new(),
            }),
            landed: Condvar::new(),
            followers: AtomicUsize::new(0),
            started: Instant::now(),
        }
    }
}

pub enum Joined<'a, K: Eq, V> {
    Leader(FlightLeader<'a, K, V>),
    Follower(Follower<K, V>),
}

impl<K: Hash + Eq, V> FlightTable<K, V> {
    pub fn new(abandoned: fn() -> V) -> Self {
        Self {
            shards: Sharded::per_core(Flights::default),
            abandoned,
        }
    }

    pub fn join(&self, key: K) -> Joined<'_, K, V> {
        self.join_hashed(self.shards.hashed(key))
    }

    /// A thread that leads must not block on a follower of the same key.
    pub fn join_hashed(&self, key: Hashed<K>) -> Joined<'_, K, V> {
        let mut flights = self.shards.lock_for(&key);
        if let Some(flight) = flights.get(&key) {
            return Joined::Follower(Follower::of(&flight.0));
        }
        let flight = Arc::new(Flight::new(key));
        flights.insert(InFlight(flight.clone()));
        Joined::Leader(FlightLeader::of(TableRef::Borrowed(self), flight))
    }

    pub fn follow(self: &Arc<Self>, key: K) -> (Follower<K, V>, Option<FlightLeader<'static, K, V>>)
    where
        K: 'static,
        V: 'static,
    {
        let key = self.shards.hashed(key);
        let mut flights = self.shards.lock_for(&key);
        if let Some(flight) = flights.get(&key) {
            return (Follower::of(&flight.0), None);
        }
        let flight = Arc::new(Flight::new(key));
        flights.insert(InFlight(flight.clone()));
        let follower = Follower::of(&flight);
        let table = TableRef::Shared(self.clone());
        (follower, Some(FlightLeader::of(table, flight)))
    }

    pub fn in_flight(&self) -> usize {
        self.shards.each().map(|flights| flights.len()).sum()
    }

    pub fn is_followed(&self, matches: impl Fn(&K) -> bool) -> bool {
        self.shards.each().any(|flights| {
            flights.iter().any(|InFlight(flight)| {
                matches(flight.key.key()) && flight.followers.load(Ordering::SeqCst) > 0
            })
        })
    }
}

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

pub struct FlightLeader<'a, K: Eq, V> {
    table: TableRef<'a, K, V>,
    flight: Arc<Flight<K, V>>,
    landed: bool,
}

impl<'a, K: Eq, V> FlightLeader<'a, K, V> {
    fn of(table: TableRef<'a, K, V>, flight: Arc<Flight<K, V>>) -> Self {
        Self {
            table,
            flight,
            landed: false,
        }
    }

    pub fn key(&self) -> &Hashed<K> {
        &self.flight.key
    }

    /// None can join once the flight has left the table, as joins take the shard lock.
    fn land(&mut self, result: impl FnOnce() -> V) {
        self.landed = true;
        let key = &self.flight.key;
        self.table.shards.lock_for(key).remove(key);
        if self.flight.followers.load(Ordering::SeqCst) == 0 {
            return;
        }
        let result = result();
        let mut state = self.flight.state.lock_recover();
        state.result = Some(result);
        let notify = std::mem::take(&mut state.notify);
        drop(state);
        self.flight.landed.notify_all();
        for (mailbox, ticket) in notify {
            mailbox.post(ticket);
        }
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

pub struct Follower<K, V> {
    flight: Arc<Flight<K, V>>,
}

impl<K, V> Follower<K, V> {
    /// Call with the flight's shard locked, so its leader sees this follower when it lands.
    fn of(flight: &Arc<Flight<K, V>>) -> Self {
        flight.followers.fetch_add(1, Ordering::SeqCst);
        Self {
            flight: flight.clone(),
        }
    }

    /// The same for all its followers, so they give up together.
    pub fn started(&self) -> Instant {
        self.flight.started
    }

    /// False once it has landed; no ticket comes then.
    pub fn notify(&self, mailbox: &Arc<Mailbox>, ticket: u64) -> bool {
        let mut state = self.flight.state.lock_recover();
        let flying = state.result.is_none();
        if flying {
            state.notify.push((mailbox.clone(), ticket));
        }
        flying
    }
}

impl<K, V: Clone> Follower<K, V> {
    pub fn landed(&self) -> Option<V> {
        self.flight.state.lock_recover().result.clone()
    }

    pub fn wait(&self, timeout: Duration) -> Option<V> {
        let state = self.flight.state.lock_recover();
        let (state, _) = self
            .flight
            .landed
            .wait_timeout_while(state, timeout, |state| state.result.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        state.result.clone()
    }

    pub fn land(&self) -> V {
        let mut state = self.flight.state.lock_recover();
        loop {
            if let Some(result) = &state.result {
                return result.clone();
            }
            state = self
                .flight
                .landed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl<K, V> Drop for Follower<K, V> {
    fn drop(&mut self) {
        self.flight.followers.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
#[path = "../tests/unit/flight.rs"]
mod tests;
