//! Requests in flight: identical ones wait for the one that went out and share its result.

use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::ThreadId;
use std::time::Duration;

use crate::{Hashed, HashedMap, MutexExt, Sharded};

/// Every flight, found by its key.
pub struct FlightTable<K, V> {
    shards: Sharded<Flights<K, V>>,
    /// What followers get from a leader that ends without a result, as one that panics does.
    abandoned: fn() -> V,
}

struct Flights<K, V> {
    /// This shard's part of the table's capacity.
    cap: usize,
    map: HashedMap<K, Arc<Flight<V>>>,
}

struct Flight<V> {
    landing: Mutex<Landing<V>>,
    landed: Condvar,
    /// So a flight no one follows copies no result.
    followers: AtomicUsize,
    leader: ThreadId,
}

struct Landing<V> {
    result: Option<V>,
    /// Rung when the result lands, each with how many followers watch it, so followers that share
    /// a bell ring it once.
    bells: Vec<(SocketAddr, usize)>,
}

/// How a request takes part in the flight for its key.
pub enum Joined<'a, K: Eq, V> {
    /// Makes the request and shares the result.
    Leader(FlightLeader<'a, K, V>),
    /// Waits for the leader's result.
    Follower(Follower<V>),
    /// Makes the request without sharing: the table is full, or this thread leads the flight and
    /// would wait on itself.
    Alone,
}

impl<K: Hash + Eq + Clone, V> FlightTable<K, V> {
    /// Past `capacity` flights, new requests go alone.
    pub fn new(capacity: usize, abandoned: fn() -> V) -> Self {
        Self {
            shards: Sharded::new(capacity, |cap| Flights {
                cap,
                map: HashedMap::default(),
            }),
            abandoned,
        }
    }

    pub fn join(&self, key: K) -> Joined<'_, K, V> {
        let key = self.shards.hashed(key);
        let mut flights = self.shards.lock_for(&key);
        if let Some(flight) = flights.map.get(&key) {
            if flight.leader == std::thread::current().id() {
                return Joined::Alone;
            }
            flight.followers.fetch_add(1, Ordering::SeqCst);
            return Joined::Follower(Follower {
                flight: flight.clone(),
                bell: None,
            });
        }
        if flights.map.len() >= flights.cap {
            return Joined::Alone;
        }
        let flight = Arc::new(Flight {
            landing: Mutex::new(Landing {
                result: None,
                bells: Vec::new(),
            }),
            landed: Condvar::new(),
            followers: AtomicUsize::new(0),
            leader: std::thread::current().id(),
        });
        flights.map.insert(key.clone(), flight.clone());
        Joined::Leader(FlightLeader {
            table: self,
            key,
            flight,
            joinable: true,
            landed: false,
        })
    }

    pub fn in_flight(&self) -> usize {
        self.shards.each().map(|flights| flights.map.len()).sum()
    }

    /// Whether a request follows a flight whose key `matches`.
    pub fn is_followed(&self, matches: impl Fn(&K) -> bool) -> bool {
        self.shards.each().any(|flights| {
            flights.map.iter().any(|(key, flight)| {
                matches(key.key()) && flight.followers.load(Ordering::SeqCst) > 0
            })
        })
    }
}

/// Dropped without a result, it hands its followers the table's `abandoned` value.
pub struct FlightLeader<'a, K: Eq, V> {
    table: &'a FlightTable<K, V>,
    key: Hashed<K>,
    flight: Arc<Flight<V>>,
    /// In the table, where later requests join it.
    joinable: bool,
    landed: bool,
}

impl<K: Eq, V> FlightLeader<'_, K, V> {
    pub fn key(&self) -> &K {
        self.key.key()
    }

    /// Takes the flight out of the table, so later requests start their own. The leader stays while
    /// a request follows it; otherwise the flight ends here, without a result.
    pub fn close(mut self) -> Option<Self> {
        self.leave_table();
        if self.flight.followers.load(Ordering::SeqCst) > 0 {
            return Some(self);
        }
        self.landed = true;
        None
    }

    /// Joining takes the shard lock, so a follower counted before the removal is seen after it.
    fn leave_table(&mut self) {
        if std::mem::take(&mut self.joinable) {
            self.table.shards.lock_for(&self.key).map.remove(&self.key);
        }
    }

    /// Makes the result only for followers. They join through the table, so none can join once the
    /// flight has left it.
    fn land(&mut self, result: impl FnOnce() -> V) {
        self.landed = true;
        self.leave_table();
        if self.flight.followers.load(Ordering::SeqCst) == 0 {
            return;
        }
        let bells = {
            let mut landing = self.flight.landing.lock_recover();
            landing.result = Some(result());
            std::mem::take(&mut landing.bells)
        };
        self.flight.landed.notify_all();
        for (bell, _) in bells {
            crate::poll::ring(bell);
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

/// Counted by its flight until dropped.
pub struct Follower<V> {
    flight: Arc<Flight<V>>,
    bell: Option<SocketAddr>,
}

impl<V> Follower<V> {
    /// Rings `bell` when the result lands, for a follower that waits on sockets rather than in
    /// `wait`; a result that landed before rings nothing, so check `result` after watching.
    /// Replaces the bell it watched before.
    pub fn watch(&mut self, bell: SocketAddr) {
        let mut landing = self.flight.landing.lock_recover();
        if let Some(watched) = self.bell.replace(bell) {
            landing.unwatch(watched);
        }
        landing.watch(bell);
    }
}

impl<V: Clone> Follower<V> {
    /// The leader's result, once it has landed.
    pub fn result(&self) -> Option<V> {
        self.flight.landing.lock_recover().result.clone()
    }

    /// None past `timeout`.
    pub fn wait(self, timeout: Duration) -> Option<V> {
        let landing = self.flight.landing.lock_recover();
        let (landing, _) = self
            .flight
            .landed
            .wait_timeout_while(landing, timeout, |landing| landing.result.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        landing.result.clone()
    }
}

impl<V> Drop for Follower<V> {
    fn drop(&mut self) {
        if let Some(bell) = self.bell {
            self.flight.landing.lock_recover().unwatch(bell);
        }
        self.flight.followers.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<V> Landing<V> {
    fn watch(&mut self, bell: SocketAddr) {
        match self.bells.iter_mut().find(|(watched, _)| *watched == bell) {
            Some((_, watchers)) => *watchers += 1,
            None => self.bells.push((bell, 1)),
        }
    }

    /// After the landing took the bells, there is none to stop.
    fn unwatch(&mut self, bell: SocketAddr) {
        let Some(at) = self.bells.iter().position(|(watched, _)| *watched == bell) else {
            return;
        };
        self.bells[at].1 -= 1;
        if self.bells[at].1 == 0 {
            self.bells.swap_remove(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::poll::{readable, Bell};

    type Answer = Result<u16, ()>;
    type Table = FlightTable<u8, Answer>;

    const KEY: u8 = 7;

    /// One shard, so a table of this size fills with its first keys.
    const CAPACITY: usize = 64;

    fn table() -> Table {
        FlightTable::new(CAPACITY, || Err(()))
    }

    fn lead(table: &Table) -> FlightLeader<'_, u8, Answer> {
        match table.join(KEY) {
            Joined::Leader(leader) => leader,
            _ => panic!("첫 요청은 리더여야 합니다"),
        }
    }

    fn follower(table: &Table) -> Follower<Answer> {
        match table.join(KEY) {
            Joined::Follower(follower) => follower,
            _ => panic!("다른 스레드의 같은 요청은 팔로워여야 합니다"),
        }
    }

    /// From another thread, since the leader's own thread goes alone.
    fn follow(table: &Table) -> Follower<Answer> {
        std::thread::scope(|scope| scope.spawn(|| follower(table)).join().unwrap())
    }

    fn rung(bell: &Bell, wait: Duration) -> bool {
        let rung = readable(bell.socket(), wait).unwrap();
        bell.drain();
        rung
    }

    #[test]
    fn a_waiting_follower_is_woken_with_the_leaders_result() {
        let table = table();
        let leader = lead(&table);
        let (joined, on_join) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                let follower = follower(&table);
                joined.send(()).unwrap();
                follower.wait(Duration::from_secs(5))
            });
            on_join.recv().unwrap();
            std::thread::sleep(Duration::from_millis(50));
            leader.finish(&Ok(0x3131));
            assert_eq!(waiting.join().unwrap(), Some(Ok(0x3131)));
        });
        assert_eq!(table.in_flight(), 0);
    }

    /// Waiting on itself would hang.
    #[test]
    fn the_leaders_own_thread_goes_alone() {
        let table = table();
        let _leader = lead(&table);
        assert!(matches!(table.join(KEY), Joined::Alone));
        assert!(!table.is_followed(|key| *key == KEY));
        let _follower = follow(&table);
        assert!(table.is_followed(|key| *key == KEY));
    }

    #[test]
    fn a_full_table_sends_new_requests_alone_and_still_shares_its_flights() {
        let table = table();
        let leaders: Vec<_> = (0..CAPACITY as u8)
            .map(|key| match table.join(key) {
                Joined::Leader(leader) => leader,
                _ => panic!("테이블이 차기 전의 새 요청은 리더여야 합니다"),
            })
            .collect();
        assert!(matches!(table.join(u8::MAX), Joined::Alone));
        let shared = std::thread::scope(|scope| {
            scope
                .spawn(|| matches!(table.join(0), Joined::Follower(_)))
                .join()
                .unwrap()
        });
        assert!(
            shared,
            "테이블이 가득 차도 이미 진행 중인 요청에는 합류시켜야 합니다"
        );
        assert_eq!(table.in_flight(), leaders.len());
    }

    #[test]
    fn a_follower_gives_up_at_its_deadline() {
        let table = table();
        let _leader = lead(&table);
        assert_eq!(follow(&table).wait(Duration::from_millis(20)), None);
    }

    /// A panic while leading must not leave the followers waiting.
    #[test]
    fn a_leader_dropped_without_a_result_fails_its_followers() {
        let table = table();
        let leader = lead(&table);
        let follower = follow(&table);
        drop(leader);
        assert_eq!(follower.wait(Duration::ZERO), Some(Err(())));
        assert_eq!(table.in_flight(), 0);
    }

    /// A later request must not join a flight its leader gave up on.
    #[test]
    fn a_closed_flight_takes_no_one_new_and_still_answers_its_followers() {
        let table = table();
        assert!(
            lead(&table).close().is_none(),
            "팔로워가 없으면 닫을 때 끝나야 합니다"
        );
        assert_eq!(table.in_flight(), 0);

        let leader = lead(&table);
        let follower = follow(&table);
        let closed = leader
            .close()
            .expect("팔로워가 있으면 리더로 남아야 합니다");
        let _next = lead(&table);
        closed.finish(&Ok(1));
        assert_eq!(follower.result(), Some(Ok(1)));
        assert_eq!(
            table.in_flight(),
            1,
            "닫은 리더가 끝나도 같은 키로 새로 시작한 요청은 남아야 합니다"
        );
    }

    /// Followers on one thread share its bell.
    #[test]
    fn a_bell_rings_while_a_follower_still_watches_it() {
        let table = table();
        let bell = Bell::new().unwrap();
        let two_followers = || {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| (follower(&table), follower(&table)))
                    .join()
                    .unwrap()
            })
        };

        let leader = lead(&table);
        let (mut left, mut stays) = two_followers();
        left.watch(bell.addr());
        stays.watch(bell.addr());
        drop(left);
        leader.finish(&Ok(2));
        assert!(
            rung(&bell, Duration::from_secs(5)),
            "아직 지켜보는 팔로워가 있으면 Bell 을 울려야 합니다"
        );
        assert_eq!(stays.result(), Some(Ok(2)));

        let leader = lead(&table);
        let (mut left, stays) = two_followers();
        left.watch(bell.addr());
        drop(left);
        leader.finish(&Ok(3));
        assert!(
            !rung(&bell, Duration::from_millis(100)),
            "지켜보는 팔로워가 없으면 Bell 을 울리지 않아야 합니다"
        );
        assert_eq!(stays.result(), Some(Ok(3)));
    }
}
