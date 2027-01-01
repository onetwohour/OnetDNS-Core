use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Barrier;

use super::*;
use crate::raft::testing::{has_followed, CAPACITY, PART};
use crate::raft::{Config, VoterChange};
use crate::transport::proposal::PROPOSAL_TIMEOUT;
use crate::transport::testing::{peer, seed, TEST_VERSION};
use onetdns_core::test_time::WAIT;

const QUICK_ELECTION: Config = Config {
    election_base: 2,
    heartbeat: 1,
    capacity: CAPACITY,
    part_bytes: PART,
};

const SLOW_ELECTION: Config = Config {
    election_base: 100,
    ..QUICK_ELECTION
};

const NO_ELECTION: Config = Config {
    election_base: 100 * SLOW_ELECTION.election_base,
    ..SLOW_ELECTION
};

/// Every listener is bound up front, so no other socket takes a late node's address.
struct Cluster {
    timing: Config,
    voting: Vec<NodeId>,
    members: Vec<(NodeId, SocketAddr)>,
    listeners: HashMap<NodeId, TcpListener>,
    nodes: HashMap<NodeId, RaftHandle>,
}

impl Cluster {
    fn new(size: NodeId, timing: Config) -> Self {
        let listeners: HashMap<_, _> = (1..=size)
            .map(|id| (id, TcpListener::bind("127.0.0.1:0").unwrap()))
            .collect();
        Self {
            timing,
            voting: Vec::new(),
            members: listeners
                .iter()
                .map(|(&id, listener)| (id, listener.local_addr().unwrap()))
                .collect(),
            listeners,
            nodes: HashMap::new(),
        }
    }

    fn single(machine: impl StateMachine) -> Self {
        let mut cluster = Self::new(1, QUICK_ELECTION);
        cluster.start(1, TEST_VERSION, machine).unwrap();
        cluster.elect(&[1]);
        cluster
    }

    fn start(
        &mut self,
        id: NodeId,
        version: &'static str,
        machine: impl StateMachine,
    ) -> Result<(), String> {
        let others = self.members.iter().filter(|(member, _)| *member != id);
        let ids = self.members.iter().map(|(member, _)| *member).collect();
        let mut node = RaftNode::new(id, ids, self.timing.clone());
        if self.voting.contains(&id) {
            has_followed(&mut node, &self.voting);
        }
        let handle = RaftServer {
            version,
            listener: self.listeners.remove(&id).unwrap(),
            peers: others
                .map(|&(member, address)| (member, peer(member, address)))
                .collect(),
            node,
            tick: Duration::from_millis(10),
            secret: &[7; 32],
            seed: &seed(id),
            next_seed: None,
        }
        .spawn(machine)?;
        self.nodes.insert(id, handle);
        Ok(())
    }

    fn elect(&self, ids: &[NodeId]) -> NodeId {
        let mut leader = None;
        let elected = wait_until(|| {
            leader = ids.iter().copied().find(|id| self.node(*id).is_leader());
            leader.is_some() && ids.iter().all(|id| self.node(*id).leader() == leader)
        });
        assert!(elected, "{ids:?} 가 리더를 뽑지 못했습니다");
        leader.unwrap()
    }

    fn address(&self, id: NodeId) -> SocketAddr {
        let mut members = self.members.iter();
        members.find(|(member, _)| *member == id).unwrap().1
    }

    fn node(&self, id: NodeId) -> &RaftHandle {
        &self.nodes[&id]
    }

    fn view(&self, id: NodeId, peer: NodeId) -> String {
        let status = self.node(id).status_json("Native", 1);
        let start = status
            .rfind(&format!("{{\"id\":{peer},"))
            .expect("노드 항목");
        let end = status[start..].find('}').expect("항목 끝") + start;
        status[start..=end].to_string()
    }
}

impl Drop for Cluster {
    /// All stop before any is joined, so none waits out an election the others started.
    fn drop(&mut self) {
        for node in self.nodes.values() {
            node.shared.stopped.raise();
        }
        for node in self.nodes.values() {
            node.shared.stop();
        }
    }
}

#[derive(Clone, Default)]
struct Record(Arc<Mutex<Vec<u8>>>);

impl Record {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock_recover().clone()
    }
}

impl StateMachine for Record {
    fn apply(&mut self, entry: &[u8]) -> Result<(), ApplyError> {
        self.0.lock_recover().extend_from_slice(entry);
        Ok(())
    }

    fn snapshot(&self) -> Result<Vec<u8>, String> {
        Ok(self.bytes())
    }

    fn install(&mut self, snapshot: &[u8]) -> Result<(), ApplyError> {
        *self.0.lock_recover() = snapshot.to_vec();
        Ok(())
    }
}

struct OnApply<F>(F);

impl<F> StateMachine for OnApply<F>
where
    F: FnMut(&[u8]) -> Result<(), ApplyError> + Send + 'static,
{
    fn apply(&mut self, entry: &[u8]) -> Result<(), ApplyError> {
        (self.0)(entry)
    }

    fn snapshot(&self) -> Result<Vec<u8>, String> {
        Ok(b"test-snapshot".to_vec())
    }

    fn install(&mut self, _: &[u8]) -> Result<(), ApplyError> {
        Ok(())
    }
}

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + WAIT;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

fn propose_together(
    node: &RaftHandle,
    entries: impl ExactSizeIterator<Item = String>,
) -> Vec<Result<u64, ProposalError>> {
    let start = Arc::new(Barrier::new(entries.len()));
    let proposals: Vec<_> = entries
        .map(|entry| {
            let node = node.clone();
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                node.propose(entry.as_bytes(), |_| Ok(0))
            })
        })
        .collect();
    proposals
        .into_iter()
        .map(|proposal| proposal.join().unwrap())
        .collect()
}

#[test]
fn shutdown_drains_an_already_appended_proposal() {
    let applied = Arc::new(AtomicBool::new(false));
    let applied_in_machine = applied.clone();
    let mut cluster = Cluster::new(1, SLOW_ELECTION);
    let machine = OnApply(move |_: &[u8]| {
        std::thread::sleep(Duration::from_millis(200));
        applied_in_machine.store(true, Ordering::Release);
        Ok(())
    });
    cluster.start(1, TEST_VERSION, machine).unwrap();
    cluster.elect(&[1]);
    let node = cluster.node(1);

    let proposer = node.clone();
    let proposal = std::thread::spawn(move || proposer.propose(b"change", |_| Ok(0)));
    assert!(wait_until(
        || node.shared.node.lock_recover().last_index() == 2
    ));
    node.shutdown();

    assert_eq!(proposal.join().unwrap(), Ok(2));
    assert!(applied.load(Ordering::Acquire));
    assert_eq!(node.shared.node.lock_recover().last_applied(), 2);
}

#[test]
fn shutdown_does_not_wait_for_an_entry_the_machine_gives_up() {
    let cluster = Cluster::single(OnApply(|_: &[u8]| Err(ApplyError::Stopping)));
    let node = cluster.node(1);

    let proposer = node.clone();
    let proposal = std::thread::spawn(move || proposer.propose(b"change", |_| Ok(0)));
    assert!(wait_until(|| node.shared.stopped.is_raised()));
    let started = Instant::now();
    node.shutdown();

    assert!(proposal.join().unwrap().is_err());
    assert!(
        started.elapsed() < PROPOSAL_TIMEOUT,
        "포기한 항목을 기다렸습니다"
    );
    let state = node.shared.node.lock_recover();
    assert_eq!(state.fatal_error(), None, "포기를 실패로 다뤘습니다");
    assert_eq!(
        state.last_applied(),
        1,
        "포기한 항목을 적용했다고 적었습니다"
    );
}

#[test]
fn a_stop_does_not_wait_out_a_slow_apply() {
    let released = Arc::new(AtomicBool::new(false));
    let released_in_machine = released.clone();
    let cluster = Cluster::single(OnApply(move |_: &[u8]| {
        assert!(wait_until(|| released_in_machine.load(Ordering::Acquire)));
        Ok(())
    }));
    let node = cluster.node(1);

    let proposer = node.clone();
    let proposal = std::thread::spawn(move || proposer.propose(b"change", |_| Ok(0)));
    assert!(wait_until(
        || node.shared.node.lock_recover().last_index() == 2
    ));
    node.shared.drain();
    node.shared.halt();
    let proposed = proposal.join().unwrap();
    released.store(true, Ordering::Release);

    let stopped = "The Raft node stopped before the change was applied";
    assert_eq!(proposed, Err(ProposalError::Undetermined(stopped.into())));
}

#[test]
fn a_refused_proposal_never_enters_the_log() {
    let cluster = Cluster::single(Record::default());
    let node = cluster.node(1);

    assert_eq!(
        node.propose(b"change", |_| Err("refused".into())),
        Err(ProposalError::Refused("refused".into()))
    );
    let too_large = node.propose(b"change", |_| Ok(CAPACITY + 1));
    assert!(
        matches!(too_large, Err(ProposalError::Refused(_))),
        "{too_large:?}"
    );
    assert_eq!(node.shared.node.lock_recover().last_index(), 1);
}

#[test]
fn a_proposal_whose_check_outlasts_the_stop_never_enters_the_log() {
    let cluster = Cluster::single(Record::default());
    let node = cluster.node(1);

    let proposed = node.propose(b"change", |_| {
        node.shared.halt();
        Ok(0)
    });
    assert!(
        matches!(proposed, Err(ProposalError::Rejected(_))),
        "멈춘 노드가 제안을 받았습니다: {proposed:?}"
    );
    assert_eq!(node.shared.node.lock_recover().last_index(), 1);
}

#[test]
fn a_proposal_is_checked_after_every_earlier_entry_applies() {
    let applied = Arc::new(AtomicBool::new(false));
    let applied_in_machine = applied.clone();
    let cluster = Cluster::single(OnApply(move |entry: &[u8]| {
        if entry == b"slow" {
            std::thread::sleep(Duration::from_millis(200));
            applied_in_machine.store(true, Ordering::Release);
        }
        Ok(())
    }));
    let node = cluster.node(1);
    let proposer = node.clone();
    let slow = std::thread::spawn(move || proposer.propose(b"slow", |_| Ok(0)));
    assert!(wait_until(
        || node.shared.node.lock_recover().last_index() == 2
    ));

    let next = node.propose(b"next", |_| {
        if applied.load(Ordering::Acquire) {
            Ok(0)
        } else {
            Err("앞선 항목이 적용되기 전에 검사했습니다".into())
        }
    });
    assert_eq!(next, Ok(3));
    assert_eq!(slow.join().unwrap(), Ok(2));
}

#[test]
fn a_proposal_overtaken_by_another_is_checked_again() {
    let cluster = Cluster::single(Record::default());
    let node = cluster.node(1);
    let checks = AtomicUsize::new(0);

    let second = node.propose(b"second", |_| {
        if checks.fetch_add(1, Ordering::Relaxed) == 0 {
            assert_eq!(node.propose(b"first", |_| Ok(0)), Ok(2));
        }
        Ok(0)
    });
    assert_eq!(second, Ok(3));
    assert_eq!(
        checks.load(Ordering::Relaxed),
        2,
        "앞질러 들어간 항목을 적용한 상태로 다시 검사해야 합니다"
    );
}

#[test]
fn concurrent_proposals_keep_distinct_contiguous_results() {
    let applied = Arc::new(AtomicUsize::new(0));
    let applied_in_machine = applied.clone();
    let cluster = Cluster::single(OnApply(move |_: &[u8]| {
        applied_in_machine.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }));

    let mut indexes: Vec<u64> =
        propose_together(cluster.node(1), (0..32).map(|id| format!("change-{id}")))
            .into_iter()
            .map(Result::unwrap)
            .collect();
    indexes.sort_unstable();

    assert_eq!(indexes, (2..=33).collect::<Vec<_>>());
    assert_eq!(applied.load(Ordering::Relaxed), 32);
}

#[test]
fn applied_state_is_snapshotted_and_log_prefix_is_reclaimed() {
    let cluster = Cluster::single(Record::default());
    let node = cluster.node(1);
    for index in 0..10 {
        node.propose(format!("change-{index}").as_bytes(), |_| Ok(0))
            .unwrap();
    }
    assert!(
        wait_until(|| node.shared.node.lock_recover().snapshot().is_some()),
        "적용 임계치에서 자동 스냅샷"
    );

    let raft = node.shared.node.lock_recover();
    let snapshot = raft.snapshot().unwrap();
    assert!(!snapshot.state().is_empty());
    assert!(
        raft.retained_log_len() < raft.last_index() as usize,
        "적용된 접두사 메모리 회수"
    );
    drop(raft);
    let status = node.status_json("Native", 1);
    assert!(status.contains("\"snapshot_index\":"));
    assert!(status.contains("\"retained_log_entries\":"));
}

#[test]
fn offline_follower_recovers_state_through_authenticated_snapshot_transport() {
    let records = [(); 3].map(|()| Record::default());
    let mut cluster = Cluster::new(
        3,
        Config {
            election_base: SLOW_ELECTION.election_base,
            heartbeat: SLOW_ELECTION.heartbeat,
            ..Config::default()
        },
    );
    cluster.voting = vec![1, 2, 3];
    for (id, record) in (1..).zip(&records[..2]) {
        cluster.start(id, TEST_VERSION, record.clone()).unwrap();
    }
    let leader = cluster.elect(&[1, 2]);
    let follower = 3 - leader;
    assert!(
        wait_until(
            || cluster.view(leader, follower).contains("\"healthy\":true")
                && cluster.view(follower, leader).contains("\"healthy\":true")
        ),
        "서로에게서 프레임을 받은 노드는 살아 있습니다"
    );
    assert!(cluster
        .view(follower, leader)
        .contains("\"role\":\"leader\""));
    assert!(cluster.view(leader, 3).contains("\"healthy\":false"));
    assert!(cluster.view(follower, 3).contains("\"healthy\":null"));
    assert!(
        cluster
            .view(leader, 3)
            .contains("\"majority_without\":true"),
        "멈춘 노드를 빼면 남은 두 노드가 과반이다"
    );
    assert!(
        cluster
            .view(leader, follower)
            .contains("\"majority_without\":false"),
        "돌고 있는 노드를 빼면 리더만 남는다"
    );
    assert!(
        cluster
            .view(follower, leader)
            .contains("\"majority_without\":null,"),
        "팔로워는 다른 노드가 도는지 모른다"
    );
    assert!(!cluster
        .view(leader, follower)
        .contains("\"match_index\":null"));
    assert!(cluster
        .view(follower, leader)
        .contains("\"match_index\":null"));
    assert!(cluster
        .node(follower)
        .status_json("Native", 1)
        .contains("\"voters\":[1,2,3],"));

    let proposals = propose_together(
        cluster.node(leader),
        (0..12).map(|index| format!("change-{index};")),
    );
    assert!(proposals.iter().all(Result::is_ok), "{proposals:?}");
    let expected = records[leader as usize - 1].bytes();
    assert!(!expected.is_empty());
    let raft = |id| cluster.nodes[&id].shared.node.lock_recover();
    assert!(
        wait_until(|| raft(leader).snapshot().is_some()),
        "리더 로그 스냅샷 생성 실패"
    );

    cluster.start(3, TEST_VERSION, records[2].clone()).unwrap();
    let raft = |id| cluster.nodes[&id].shared.node.lock_recover();
    assert!(
        wait_until(|| {
            let applied = raft(leader).last_applied();
            records[2].bytes() == expected && raft(3).last_applied() == applied
        }),
        "offline follower 스냅샷 catch-up 제한 시간 초과"
    );
    assert!(raft(3).snapshot_index() > 0);
}

#[test]
fn slow_state_machine_application_does_not_starve_heartbeats() {
    let (applying, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(Signal::default()));
    let mut cluster = Cluster::new(3, SLOW_ELECTION);
    for id in 1..=3 {
        let (applying, release) = (applying.clone(), release.clone());
        let machine = OnApply(move |_: &[u8]| {
            applying.fetch_add(1, Ordering::Release);
            release.sleep(2 * WAIT);
            Ok(())
        });
        cluster.start(id, TEST_VERSION, machine).unwrap();
    }
    let leader = cluster.elect(&[1, 2, 3]);
    let hears = |id: NodeId, from, since: Instant| {
        let contacts = &cluster.node(id).shared.contacts;
        wait_until(|| {
            let now = Instant::now();
            contacts.within(from, now - since, now)
        })
    };

    let proposer = cluster.node(leader).clone();
    let proposal = std::thread::spawn(move || proposer.propose(b"slow-apply", |_| Ok(0)));
    let all_apply = wait_until(|| applying.load(Ordering::Acquire) == 3);
    let all_talk = (0..10).all(|_| {
        let now = Instant::now();
        let mut followers = (1..=3).filter(|id| *id != leader);
        followers.all(|id| hears(id, leader, now) && hears(leader, id, now))
    });
    release.raise();

    assert!(all_apply, "모든 노드가 항목을 적용하기 시작해야 합니다");
    assert!(all_talk, "적용하는 동안에도 신호와 답이 오가야 합니다");
    assert_eq!(proposal.join().unwrap(), Ok(2));
}

#[test]
fn an_entry_that_fails_to_apply_is_not_applied_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in_machine = calls.clone();
    let cluster = Cluster::single(OnApply(move |_: &[u8]| {
        calls_in_machine.fetch_add(1, Ordering::Relaxed);
        Err(ApplyError::Failed("refused".into()))
    }));

    let proposal = cluster.node(1).propose(b"change", |_| Ok(0));
    std::thread::sleep(Duration::from_millis(200));

    assert_eq!(
        proposal,
        Err(ProposalError::Undetermined(
            "Could not apply Raft log entry 2: refused".into()
        ))
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn proposal_after_shutdown_is_rejected() {
    let cluster = Cluster::single(Record::default());
    cluster.node(1).shutdown();

    assert_eq!(
        cluster.node(1).propose(b"change", |_| Ok(0)),
        Err(ProposalError::Rejected(
            "Cannot propose a change to a stopped Raft node".into()
        ))
    );
}

#[test]
fn spawn_rejects_versions_peers_would_refuse() {
    let long: &'static str = "1".repeat(256).leak();
    for version in ["", "1.0 0", "1.0\n0", "1.0.0é", long] {
        let started = Cluster::new(1, QUICK_ELECTION).start(1, version, Record::default());
        assert!(started.is_err(), "{version:?} 로는 시작하지 않아야 합니다");
    }
}

/// A refused connection is closed right after accept; the others get nothing.
fn held(stream: &mut TcpStream) -> bool {
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    blocks(stream)
}

fn blocks(stream: &mut TcpStream) -> bool {
    matches!(
        stream.read(&mut [0]),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
    )
}

#[test]
fn an_address_holds_two_connections_for_each_peer_there() {
    let mut cluster = Cluster::new(3, NO_ELECTION);
    let address = cluster.address(1);
    cluster.start(1, TEST_VERSION, Record::default()).unwrap();
    let connect = || TcpStream::connect(address).unwrap();

    let mut streams: Vec<_> = (0..5).map(|_| connect()).collect();
    streams[4].set_read_timeout(Some(WAIT)).unwrap();
    assert!(
        !blocks(&mut streams[4]),
        "두 피어의 자리를 넘은 연결을 받았습니다"
    );
    assert!(streams[..4].iter_mut().all(held));
    drop(streams);
    assert!(
        wait_until(|| held(&mut connect())),
        "닫힌 연결의 자리는 다시 쓴다"
    );
}

#[test]
fn a_silent_connection_gives_its_place_back() {
    let mut cluster = Cluster::new(2, SLOW_ELECTION);
    let address = cluster.address(1);
    cluster.start(1, TEST_VERSION, Record::default()).unwrap();
    let connect = || TcpStream::connect(address).unwrap();

    let mut silent = [connect(), connect()];
    let mut closed = |at: usize| wait_until(|| !held(&mut silent[at]));
    assert!(closed(0) && closed(1), "프레임을 보내지 않는 연결은 닫힌다");
    assert!(
        wait_until(|| held(&mut connect())),
        "닫힌 연결의 자리는 다시 쓴다"
    );
}

#[test]
fn a_silent_connection_does_not_hold_the_stop_up() {
    let mut cluster = Cluster::new(2, NO_ELECTION);
    cluster.start(1, TEST_VERSION, Record::default()).unwrap();
    let mut silent = TcpStream::connect(cluster.address(1)).unwrap();
    assert!(held(&mut silent));
    let started = Instant::now();
    drop(cluster);
    assert!(started.elapsed() < WAIT);
}

#[test]
fn a_connection_to_a_silent_peer_is_replaced() {
    let mut cluster = Cluster::new(2, QUICK_ELECTION);
    let silent = cluster.listeners.remove(&2).unwrap();
    silent.set_nonblocking(true).unwrap();
    cluster.start(1, TEST_VERSION, Record::default()).unwrap();
    let mut first = None;
    assert!(
        wait_until(|| {
            first = silent.accept().ok();
            first.is_some()
        }),
        "노드는 상대에게 연결한다"
    );
    assert!(
        wait_until(|| silent.accept().is_ok()),
        "대답이 없으면 새로 연결한다"
    );
    drop(first);
}

#[test]
fn an_ipv4_peer_may_connect_to_an_ipv6_listener() {
    // Hosts without IPv6 cannot open the listener at all.
    let Ok(listener) = onetdns_core::listen::tcp("[::]:0".parse().unwrap()) else {
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let mut cluster = Cluster::new(2, SLOW_ELECTION);
    cluster.listeners.insert(1, listener);
    cluster.start(1, TEST_VERSION, Record::default()).unwrap();

    assert!(held(&mut TcpStream::connect(("127.0.0.1", port)).unwrap()));
}

#[test]
fn a_node_joins_and_a_leader_leaves_while_the_cluster_runs() {
    let records = [(); 4].map(|()| Record::default());
    let mut cluster = Cluster::new(
        4,
        Config {
            election_base: SLOW_ELECTION.election_base,
            heartbeat: SLOW_ELECTION.heartbeat,
            ..Config::default()
        },
    );
    cluster.voting = vec![1, 2, 3];
    for (id, record) in (1..).zip(&records) {
        cluster.start(id, TEST_VERSION, record.clone()).unwrap();
    }
    let voters = |id| {
        let status = cluster.node(id).status_json("Native", 1);
        let (_, rest) = status.split_once("\"voters\":").unwrap();
        rest[..=rest.find(']').unwrap()].to_string()
    };
    let leader = cluster.elect(&[1, 2, 3, 4]);
    assert_eq!(voters(leader), "[1,2,3]");
    let joined = |id| wait_until(|| voters(id) == "[1,2,3,4]");
    let status = cluster.node(leader).status_json("Native", 1);
    let entries = |id| status.matches(&format!("{{\"id\":{id},")).count();
    assert_eq!([1, 2, 3, 4].map(entries), [1; 4], "{status}");
    let new = cluster.view(leader, 4);
    assert!(new.contains("\"votes\":false"), "{new}");
    assert!(new.contains("\"majority_without\":null"), "{new}");
    let follower = leader % 3 + 1;
    assert_eq!(
        cluster.node(follower).change_voters(VoterChange::Add(4)),
        Err(ProposalError::Rejected(
            "This node is not the leader".into()
        ))
    );

    assert!(
        wait_until(|| cluster
            .node(leader)
            .change_voters(VoterChange::Add(4))
            .is_ok()),
        "따라잡은 노드가 들어오지 못했습니다"
    );
    assert!((1..=4).all(joined), "모든 노드가 새 목록을 받아야 합니다");
    let new = cluster.view(leader, 4);
    assert!(new.contains("\"votes\":true,\"same_peers\":true"), "{new}");
    assert!(cluster
        .view(follower, 4)
        .contains("\"votes\":true,\"same_peers\":null"));

    let left = cluster
        .node(leader)
        .change_voters(VoterChange::Remove(leader));
    assert!(left.is_ok(), "{left:?}");
    assert!(!cluster.node(leader).is_leader());
    let others: Vec<_> = (1..=4).filter(|id| *id != leader).collect();
    let next = cluster.elect(&others);
    cluster.node(next).propose(b"after", |_| Ok(0)).unwrap();
    assert!(others
        .iter()
        .all(|id| wait_until(|| records[*id as usize - 1].bytes() == b"after")));
    let gone = cluster.view(next, leader);
    assert!(gone.contains("\"votes\":false"), "{gone}");
}

#[test]
fn a_voting_node_the_settings_no_longer_list_is_shown() {
    let mut cluster = Cluster::new(2, SLOW_ELECTION);
    cluster.voting = vec![1, 2, 9];
    cluster.start(1, TEST_VERSION, Record::default()).unwrap();
    assert!(cluster
        .view(1, 9)
        .contains("\"url\":null,\"healthy\":null,\"role\":\"member\",\"votes\":true"));
    assert!(cluster.view(1, 2).contains("\"url\":\"127.0.0.1:"));
}

#[test]
fn nodes_with_a_different_version_are_kept_out_of_the_cluster() {
    let records = [(); 3].map(|()| Record::default());
    let mut cluster = Cluster::new(3, SLOW_ELECTION);
    cluster.voting = vec![1, 2, 3];
    let versions = [TEST_VERSION, TEST_VERSION, "2.0.0"];
    for (id, (record, version)) in (1..).zip(records.iter().zip(versions)) {
        cluster.start(id, version, record.clone()).unwrap();
    }
    let leader = cluster.elect(&[1, 2]);
    let follower = 3 - leader;
    assert!(
        wait_until(|| {
            cluster.view(leader, 3).contains("\"version\":\"2.0.0\"")
                && cluster.view(follower, 3).contains("\"version\":\"2.0.0\"")
                && cluster.view(3, leader).contains("\"version\":\"1.0.0\"")
        }),
        "버전이 다른 노드끼리도 서로의 버전을 알아야 합니다"
    );

    cluster.node(leader).propose(b"change", |_| Ok(0)).unwrap();
    assert!(
        wait_until(|| records[follower as usize - 1].bytes() == b"change"),
        "같은 버전의 팔로워에 적용되어야 합니다"
    );
    assert_eq!(
        cluster.node(3).leader(),
        None,
        "버전이 다른 노드는 리더를 모릅니다"
    );
    assert_eq!(cluster.node(3).shared.node.lock_recover().last_applied(), 0);
    assert!(records[2].bytes().is_empty());
    assert!(cluster
        .view(leader, follower)
        .contains("\"version\":\"1.0.0\""));
    for (id, version) in [(leader, TEST_VERSION), (3, "2.0.0")] {
        let status = cluster.node(id).status_json("Native", 1);
        assert!(
            status.contains(&format!("\"version\":\"{version}\"}},\"peers\"")),
            "{status}"
        );
    }
}
