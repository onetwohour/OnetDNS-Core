//! Requests in flight: identical ones wait for the one that went out and share its result.

use std::hash::Hash;
use std::net::SocketAddr;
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
    landing: Mutex<Landing<V>>,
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
            landing: Mutex::new(Landing {
                result: None,
                bells: Vec::new(),
            }),
            landed: Condvar::new(),
            followers: AtomicUsize::new(0),
            leader,
            started: Instant::now(),
        }
    }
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
    /// In the table, where later requests join it.
    joinable: bool,
    landed: bool,
}

impl<'a, K: Eq, V> FlightLeader<'a, K, V> {
    /// The flight is in the table.
    fn of(table: TableRef<'a, K, V>, key: Hashed<K>, flight: Arc<Flight<V>>) -> Self {
        Self {
            table,
            key,
            flight,
            joinable: true,
            landed: false,
        }
    }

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
            self.table.shards.lock_for(&self.key).remove(&self.key);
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
    /// Call with the flight's shard locked, so its leader sees this follower when it lands.
    fn of(flight: &Arc<Flight<V>>) -> Self {
        flight.followers.fetch_add(1, Ordering::SeqCst);
        Self {
            flight: flight.clone(),
            bell: None,
        }
    }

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
    pub fn wait(&self, timeout: Duration) -> Option<V> {
        let landing = self.flight.landing.lock_recover();
        let (landing, _) = self
            .flight
            .landed
            .wait_timeout_while(landing, timeout, |landing| landing.result.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        landing.result.clone()
    }

    /// None once the flight is older than `age`, so all its followers give up together.
    pub fn wait_until_age(&self, age: Duration) -> Option<V> {
        self.wait(age.saturating_sub(self.flight.started.elapsed()))
    }

    /// Waits however long the leader takes.
    pub fn land(self) -> V {
        let mut landing = self.flight.landing.lock_recover();
        loop {
            if let Some(result) = &landing.result {
                return result.clone();
            }
            landing = self
                .flight
                .landed
                .wait(landing)
                .unwrap_or_else(PoisonError::into_inner);
        }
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
    type Table = FlightTable<u16, Answer>;

    const KEY: u16 = 7;

    fn table() -> Table {
        FlightTable::new(|| Err(()))
    }

    fn lead(table: &Table) -> FlightLeader<'_, u16, Answer> {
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

    /// The thread that hands the request over waits for it as the others do.
    #[test]
    fn a_flight_handed_to_another_thread_is_followed_by_all_who_ask() {
        let table = Arc::new(table());
        let (first, leader) = table.follow(KEY);
        let leader = leader.expect("처음 물은 쪽이 리더를 받아야 합니다");
        let (second, none) = table.follow(KEY);
        assert!(none.is_none(), "진행 중인 요청에 리더를 하나 더 냈습니다");
        assert_eq!(first.wait(Duration::from_millis(20)), None);

        let led = std::thread::spawn(move || leader.finish(&Ok(9)));
        assert_eq!(first.wait(Duration::from_secs(5)), Some(Ok(9)));
        led.join().unwrap();
        assert_eq!(second.land(), Ok(9));
        assert_eq!(table.in_flight(), 0);

        let (follower, leader) = table.follow(KEY);
        drop(leader);
        assert_eq!(
            follower.land(),
            Err(()),
            "결과 없이 끝난 요청을 기다리는 쪽이 풀려나야 합니다"
        );
    }

    /// A follower that joins late waits only for what is left.
    #[test]
    fn followers_waiting_for_one_age_give_up_together() {
        let table = table();
        let _leader = lead(&table);
        std::thread::sleep(Duration::from_millis(300));
        let follower = follow(&table);
        let asked = Instant::now();
        assert_eq!(follower.wait_until_age(Duration::from_millis(300)), None);
        assert!(
            asked.elapsed() < Duration::from_millis(150),
            "늦게 온 쪽이 자기 시간을 처음부터 다시 기다렸습니다"
        );
    }

    #[test]
    fn a_new_key_leads_however_many_flights_are_in_the_air() {
        let table = table();
        let leaders: Vec<_> = (0..=u16::MAX)
            .map(|key| match table.join(key) {
                Joined::Leader(leader) => leader,
                _ => panic!("새 키의 요청은 리더여야 합니다"),
            })
            .collect();
        let shared = std::thread::scope(|scope| {
            scope
                .spawn(|| matches!(table.join(0), Joined::Follower(_)))
                .join()
                .unwrap()
        });
        assert!(shared, "진행 중인 요청에는 합류시켜야 합니다");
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
