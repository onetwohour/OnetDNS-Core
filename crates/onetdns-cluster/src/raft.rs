//! Votes and terms reach the disk before a reply goes out, or a restart could vote twice.

pub(crate) mod bytes;
mod election;
mod log;
mod replication;
mod snapshot;
mod storage;
#[cfg(test)]
#[path = "../tests/unit/raft/testing.rs"]
pub(crate) mod testing;
mod voters;

use std::collections::HashSet;
use std::fs::File;
use std::path::PathBuf;

pub use log::Change;
use log::{changes, Log};
use snapshot::IncomingSnapshot;
use storage::{load_state, StableState};

pub use bytes::{skip_later_values, MUST_UNDERSTAND};
pub(crate) use voters::has_majority;
pub use voters::VoterChange;

use crate::transport::PART_BYTES;

pub type NodeId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub term: u64,
    pub index: u64,
    pub kind: Kind,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Part,
    End,
    Voters,
}

fn follows(index: u64, entries: &[LogEntry]) -> bool {
    let indexes = (1..).map(|step| index.saturating_add(step));
    entries
        .iter()
        .map(|entry| entry.index)
        .eq(indexes.take(entries.len()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub index: u64,
    pub term: u64,
    /// The state of the machine, then who votes, then the length of that list.
    data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    RequestVote {
        term: u64,
        candidate: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    },
    RequestVoteResp {
        term: u64,
        granted: bool,
    },
    PreVote {
        term: u64,
        candidate: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    },
    PreVoteResp {
        term: u64,
        granted: bool,
    },
    AppendEntries {
        term: u64,
        leader: NodeId,
        prev_log_index: u64,
        prev_log_term: u64,
        entries: Vec<LogEntry>,
        leader_commit: u64,
    },
    AppendEntriesResp {
        term: u64,
        success: bool,
        match_index: u64,
        capacity: u64,
        listed: u64,
    },
    InstallSnapshot {
        term: u64,
        leader: NodeId,
        last_included_index: u64,
        last_included_term: u64,
        offset: u64,
        data: Vec<u8>,
        done: bool,
    },
    InstallSnapshotResp {
        term: u64,
        last_included_index: u64,
        next_offset: u64,
        installed: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub to: NodeId,
    pub msg: Msg,
}

/// In ticks. An election timeout near the heartbeat raises terms under a healthy leader.
#[derive(Debug, Clone)]
pub struct Config {
    pub election_base: u32,
    pub heartbeat: u32,
    pub(crate) capacity: usize,
    pub(crate) part_bytes: usize,
}

impl Config {
    /// The machine's state and its next, the snapshot and one coming in, what applies, a WAL frame.
    const COPIES: usize = 6 + LOG_COPIES;

    pub fn new(memory: usize) -> Self {
        Self {
            election_base: 10,
            heartbeat: 3,
            capacity: memory.saturating_sub(PART_BYTES) / Self::COPIES,
            part_bytes: PART_BYTES,
        }
    }
}

/// As much as makes a snapshot due, the change that does, and another during it.
const LOG_COPIES: usize = 3;

#[derive(Clone, Copy)]
struct Peer {
    id: NodeId,
    next: u64,
    matched: u64,
    snapshot_offset: u64,
    heard: bool,
    capacity: Option<u64>,
    listed: Option<u64>,
}

impl Peer {
    fn new(id: NodeId) -> Self {
        Self {
            id,
            next: 1,
            matched: 0,
            snapshot_offset: 0,
            heard: false,
            capacity: None,
            listed: None,
        }
    }
}

pub struct RaftNode {
    id: NodeId,
    peers: Vec<Peer>,
    listed: Vec<u8>,
    listed_digest: u64,
    role: Role,
    current_term: u64,
    voted_for: Option<NodeId>,
    log: Log,
    commit_index: u64,
    last_applied: u64,
    leader_id: Option<NodeId>,

    votes: HashSet<NodeId>,
    pre_votes: Option<(u64, HashSet<NodeId>)>,

    election_elapsed: u32,
    heartbeat_elapsed: u32,
    election_timeout: u32,
    rng_state: u64,
    cfg: Config,
    storage_path: Option<PathBuf>,
    fatal: Option<String>,
    boot_counter: u64,
    snapshot: Option<Snapshot>,
    incoming_snapshot: Option<IncomingSnapshot>,
    /// A WAL frame does not carry the snapshot.
    rewrite_state: bool,

    base_digest: Option<[u8; 32]>,
    wal_len: u64,
    wal_file: Option<File>,
}

impl RaftNode {
    pub fn new(id: NodeId, peers: Vec<NodeId>, cfg: Config) -> Self {
        Self::from_stable(id, peers, cfg, None, StableState::default())
    }

    /// A half-written frame at the end is cut off.
    pub fn new_persistent(
        id: NodeId,
        peers: Vec<NodeId>,
        cfg: Config,
        storage_path: PathBuf,
    ) -> Result<Self, String> {
        let loaded = load_state(&storage_path)?;
        let mut node = Self::from_stable(id, peers, cfg, Some(storage_path), loaded.state);
        node.base_digest = loaded.base_digest;
        node.wal_len = loaded.wal_len;
        let room = node.cfg.part_bytes;
        if node.listed.len() > room {
            let most = room / size_of::<NodeId>();
            return Err(format!("A Raft cluster has at most {most} nodes"));
        }
        Ok(node)
    }

    fn from_stable(
        id: NodeId,
        mut peers: Vec<NodeId>,
        cfg: Config,
        storage_path: Option<PathBuf>,
        stable: StableState,
    ) -> Self {
        let now = onetdns_core::unix_now_ns();
        peers.retain(|peer| *peer != id);
        peers.sort_unstable();
        peers.dedup();
        let listed = voters::listing(id, &peers);
        let mut node = Self {
            id,
            listed_digest: voters::digest(&listed),
            listed,
            peers: peers.into_iter().map(Peer::new).collect(),
            role: Role::Follower,
            current_term: stable.current_term,
            voted_for: stable.voted_for,
            log: Log::stored(stable.log),
            commit_index: stable.commit_index,
            last_applied: stable.last_applied,
            leader_id: None,
            votes: HashSet::new(),
            pre_votes: None,
            election_elapsed: 0,
            heartbeat_elapsed: 0,
            election_timeout: 0,
            rng_state: now ^ id.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15,
            cfg,
            storage_path,
            fatal: None,
            boot_counter: stable.boot_counter,
            snapshot: stable.snapshot,
            incoming_snapshot: None,
            rewrite_state: false,
            base_digest: None,
            wal_len: 0,
            wal_file: None,
        };
        node.reset_election_timeout();
        node
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    fn capacity(&self) -> usize {
        self.cfg.capacity.max(self.snapshot_bytes())
    }

    fn snapshot_bytes(&self) -> usize {
        self.snapshot
            .as_ref()
            .map_or(0, |snapshot| snapshot.data.len())
    }

    pub(crate) fn check_state(&self, bytes: usize) -> Result<(), String> {
        self.check_size(
            "The configuration the cluster shares, with this change,",
            bytes + self.voters_data().len() + Snapshot::LENGTH,
        )
    }

    pub(crate) fn check_size(&self, what: &str, bytes: usize) -> Result<(), String> {
        let known = |peer: &Peer| Some((peer.capacity?, peer.id));
        let own = (self.capacity() as u64, self.id);
        let voting = self.peers.iter().filter(|peer| self.is_voter(peer.id));
        let (room, node) = voting.filter_map(known).fold(own, Ord::min);
        if bytes as u64 <= room {
            return Ok(());
        }
        Err(format!(
            "{what} takes {bytes} bytes, but cluster node {node} has memory for only {room}"
        ))
    }

    pub fn election_timeout_ceiling(&self) -> u32 {
        self.cfg.election_base.max(2).saturating_mul(2)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn term(&self) -> u64 {
        self.current_term
    }

    pub fn leader(&self) -> Option<NodeId> {
        self.leader_id
    }

    pub fn last_index(&self) -> u64 {
        self.log
            .last()
            .map_or_else(|| self.snapshot_index(), |entry| entry.index)
    }

    pub fn commit_index(&self) -> u64 {
        self.commit_index
    }

    pub fn last_applied(&self) -> u64 {
        self.last_applied
    }

    pub fn snapshot(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    pub fn snapshot_index(&self) -> u64 {
        self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index)
    }

    pub fn retained_log_len(&self) -> usize {
        self.log.len()
    }

    pub fn is_leader(&self) -> bool {
        self.role == Role::Leader && self.fatal.is_none()
    }

    pub fn fatal_error(&self) -> Option<&str> {
        self.fatal.as_deref()
    }

    pub fn fail_stop(&mut self, error: impl Into<String>) {
        let error = error.into();
        onetdns_core::error!(
            event = "raft.fail_stop",
            node = self.id,
            term = self.current_term,
            error = %error,
            "Stopping the Raft node on an unrecoverable error"
        );
        self.fatal = Some(error);
        self.role = Role::Follower;
        self.leader_id = None;
    }

    fn peer(&self, id: NodeId) -> Option<&Peer> {
        self.peers.iter().find(|peer| peer.id == id)
    }

    fn peer_mut(&mut self, id: NodeId) -> Option<&mut Peer> {
        self.peers.iter_mut().find(|peer| peer.id == id)
    }

    fn next_random(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x == 0 {
            x = 0xa076_1d64_78bd_642f ^ self.id;
        }
        self.rng_state = x;
        x
    }

    fn log_after(&self, index: u64) -> &[LogEntry] {
        index
            .checked_sub(self.snapshot_index())
            .and_then(|skip| usize::try_from(skip).ok())
            .and_then(|skip| self.log.get(skip..))
            .unwrap_or_default()
    }

    fn batch_after(&self, index: u64) -> impl Iterator<Item = &LogEntry> {
        let room = bytes::ENTRY_HEADER_LEN + self.cfg.part_bytes;
        self.log_after(index).iter().scan(room, |room, entry| {
            *room = room.checked_sub(entry.encoded_len())?;
            Some(entry)
        })
    }

    fn term_at(&self, index: u64) -> u64 {
        match &self.snapshot {
            Some(snapshot) if snapshot.index == index => snapshot.term,
            _ => index
                .checked_sub(1)
                .and_then(|previous| self.log_after(previous).first())
                .map_or(0, |entry| entry.term),
        }
    }

    pub fn entry_term(&self, index: u64) -> u64 {
        self.term_at(index)
    }

    /// 0 after compaction would let a node that missed committed entries win this vote.
    fn last_log_term(&self) -> u64 {
        self.term_at(self.last_index())
    }

    pub fn tick(&mut self) -> Vec<Output> {
        if self.fatal.is_some() {
            return Vec::new();
        }
        match self.role {
            Role::Leader => {
                self.election_elapsed = self.election_elapsed.saturating_add(1);
                if self.election_elapsed >= self.election_timeout_ceiling() {
                    self.check_quorum();
                    if self.role != Role::Leader {
                        return Vec::new();
                    }
                }
                self.heartbeat_elapsed = self.heartbeat_elapsed.saturating_add(1);
                if self.heartbeat_elapsed >= self.cfg.heartbeat.max(1) {
                    self.heartbeat_elapsed = 0;
                    self.broadcast_append()
                } else {
                    Vec::new()
                }
            }
            Role::Follower | Role::Candidate => {
                self.election_elapsed = self.election_elapsed.saturating_add(1);
                if self.election_elapsed >= self.election_timeout {
                    self.start_pre_vote()
                } else {
                    Vec::new()
                }
            }
        }
    }

    /// A message that names a leader or candidate other than `from` is refused.
    #[expect(clippy::too_many_lines)]
    pub fn step(&mut self, from: NodeId, msg: Msg) -> Vec<Output> {
        if self.fatal.is_some() || self.peer(from).is_none() {
            return Vec::new();
        }
        if matches!(&msg, Msg::RequestVote { candidate, .. } if *candidate != from)
            || matches!(&msg, Msg::PreVote { candidate, .. } if *candidate != from)
            || matches!(&msg, Msg::AppendEntries { leader, .. } if *leader != from)
            || matches!(&msg, Msg::InstallSnapshot { leader, .. } if *leader != from)
        {
            return Vec::new();
        }
        // A pre-vote names a term nobody holds yet; only a refusal carries the sender's real term.
        let msg_term = match &msg {
            Msg::PreVote { .. } | Msg::PreVoteResp { granted: true, .. } => 0,
            Msg::RequestVote { term, .. }
            | Msg::RequestVoteResp { term, .. }
            | Msg::PreVoteResp { term, .. }
            | Msg::AppendEntries { term, .. }
            | Msg::AppendEntriesResp { term, .. }
            | Msg::InstallSnapshot { term, .. }
            | Msg::InstallSnapshotResp { term, .. } => *term,
        };
        if msg_term > self.current_term {
            if self.role == Role::Leader {
                onetdns_core::warn!(
                    event = "raft.stepped_down",
                    node = self.id,
                    term = msg_term,
                    "Saw a higher term; stepping down as Raft leader"
                );
            }
            self.current_term = msg_term;
            self.role = Role::Follower;
            self.voted_for = None;
            self.leader_id = None;
            self.pre_votes = None;
            self.incoming_snapshot = None;
            self.reset_election_timeout();
            if self.persist().is_err() {
                return Vec::new();
            }
        }

        match msg {
            Msg::RequestVote {
                term,
                candidate,
                last_log_index,
                last_log_term,
            } => self.handle_request_vote(term, candidate, last_log_index, last_log_term),
            Msg::RequestVoteResp { term, granted } => self.handle_vote_resp(from, term, granted),
            Msg::PreVote {
                term,
                candidate,
                last_log_index,
                last_log_term,
            } => self.handle_pre_vote(term, candidate, last_log_index, last_log_term),
            Msg::PreVoteResp { term, granted } => self.handle_pre_vote_resp(from, term, granted),
            Msg::AppendEntries {
                term,
                leader,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            } => self.handle_append(
                term,
                leader,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            ),
            Msg::AppendEntriesResp {
                term,
                success,
                match_index,
                capacity,
                listed,
            } => self.handle_append_resp(from, term, success, match_index, capacity, listed),
            Msg::InstallSnapshot {
                term,
                leader,
                last_included_index,
                last_included_term,
                offset,
                data,
                done,
            } => self.handle_install_snapshot(
                term,
                leader,
                last_included_index,
                last_included_term,
                offset,
                data,
                done,
            ),
            Msg::InstallSnapshotResp {
                term,
                last_included_index,
                next_offset,
                installed,
            } => self.handle_install_snapshot_resp(
                from,
                term,
                last_included_index,
                next_offset,
                installed,
            ),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/raft.rs"]
mod tests;
