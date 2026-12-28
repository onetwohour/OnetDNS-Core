//! Raft consensus state machine. It does no I/O apart from persisting the state file and the
//! WAL: votes and terms must reach disk before any reply goes out, or after a restart the node
//! could vote twice in one term and the cluster could elect two leaders.

pub(crate) mod bytes;
mod election;
mod log;
mod replication;
mod snapshot;
mod storage;
#[cfg(test)]
mod testing;
mod voters;

use std::collections::HashSet;
use std::fs::File;
use std::path::PathBuf;

use log::Log;
use snapshot::IncomingSnapshot;
use storage::{load_state, StableState};

pub use bytes::{skip_later_values, MUST_UNDERSTAND};
pub(crate) use voters::majority_without;

pub type NodeId = u64;

/// Applied entries that make a snapshot due: what the largest snapshot takes, so writing it never
/// costs more than the log it replaces. Small under test to exercise compaction.
#[cfg(not(test))]
const SNAPSHOT_LOG_BYTES: usize = MAX_SNAPSHOT_BYTES;
#[cfg(test)]
const SNAPSHOT_LOG_BYTES: usize = 256;

pub const MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
pub(crate) const TEST_MAX_ENTRY_BYTES: usize = 256 * 1024;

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
    pub data: Vec<u8>,
}

/// Whether `entries` go on after `index` without a gap, and none is longer than `max_entry_bytes`.
fn follows(index: u64, entries: &[LogEntry], max_entry_bytes: usize) -> bool {
    entries
        .iter()
        .zip((1..).map(|step| index.saturating_add(step)))
        .all(|(entry, index)| entry.index == index && entry.data.len() <= max_entry_bytes)
}

/// State applied up to a point; the result of log compaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Last index the snapshot covers.
    pub index: u64,
    pub term: u64,
    pub data: Vec<u8>,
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
    /// Asks whether an election in `term` could win, before the candidate raises its own term.
    PreVote {
        term: u64,
        candidate: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    },
    /// `term` is the asked term when granted, and the responder's own term when refused.
    PreVoteResp {
        term: u64,
        granted: bool,
    },
    /// Replicates the log; with no entries it is a heartbeat.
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
    },
    /// Sends a snapshot chunk to a follower whose next entries were compacted away.
    InstallSnapshot {
        term: u64,
        leader: NodeId,
        last_included_index: u64,
        last_included_term: u64,
        offset: u64,
        data: Vec<u8>,
        done: bool,
    },
    /// `next_offset` tells the leader where to resume.
    InstallSnapshotResp {
        term: u64,
        last_included_index: u64,
        next_offset: u64,
        installed: bool,
    },
}

/// A message the state machine asks the caller to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub to: NodeId,
    pub msg: Msg,
}

/// Timing, in ticks, and the longest entry. The election timeout must stay well above the
/// heartbeat; otherwise followers start elections under a healthy leader and terms climb without
/// progress.
#[derive(Debug, Clone)]
pub struct Config {
    /// Base election timeout; each node adds random jitter.
    pub election_base: u32,
    pub heartbeat: u32,
    /// The longest entry the application proposes. One message carries it, and a snapshot goes out
    /// in chunks no longer.
    pub max_entry_bytes: usize,
}

impl Config {
    /// Elections take at least three heartbeats.
    pub fn new(max_entry_bytes: usize) -> Self {
        Self {
            election_base: 10,
            heartbeat: 3,
            max_entry_bytes,
        }
    }

    /// Entry headers included.
    pub(crate) fn max_append_bytes(&self) -> usize {
        bytes::ENTRY_HEADER_LEN + self.max_entry_bytes
    }
}

#[cfg(test)]
impl Default for Config {
    fn default() -> Self {
        Self::new(TEST_MAX_ENTRY_BYTES)
    }
}

/// Another node. All but its id is what this node learned of it as the leader of this term.
#[derive(Clone, Copy)]
struct Peer {
    id: NodeId,
    /// The next entry to send.
    next: u64,
    /// The last entry its log is known to share.
    matched: u64,
    /// How much of the snapshot it has received.
    snapshot_offset: u64,
    /// Answered since the last quorum check.
    heard: bool,
}

impl Peer {
    fn new(id: NodeId) -> Self {
        Self {
            id,
            next: 1,
            matched: 0,
            snapshot_offset: 0,
            heard: false,
        }
    }
}

/// Invariant: `commit_index >= last_applied`, and committed entries are on a majority.
pub struct RaftNode {
    id: NodeId,
    peers: Vec<Peer>,
    role: Role,
    current_term: u64,
    voted_for: Option<NodeId>,
    log: Log,
    commit_index: u64,
    last_applied: u64,
    leader_id: Option<NodeId>,

    votes: HashSet<NodeId>,
    /// The term a pre-vote round asks about, and who granted it.
    pre_votes: Option<(u64, HashSet<NodeId>)>,

    /// Ticks since the leader was last heard from; on the leader, since its last quorum check.
    election_elapsed: u32,
    heartbeat_elapsed: u32,
    /// Randomized per node so nodes do not all stand at once.
    election_timeout: u32,
    rng_state: u64,
    cfg: Config,
    storage_path: Option<PathBuf>,
    /// An unrecoverable error; the node stops making progress.
    fatal: Option<String>,
    /// Boot epoch; never goes back across restarts.
    boot_counter: u64,
    snapshot: Option<Snapshot>,
    incoming_snapshot: Option<IncomingSnapshot>,
    /// The next persist rewrites the state file: a WAL frame carries neither the snapshot nor the
    /// voters.
    rewrite_state: bool,

    /// Hash of the current state file, which the WAL names.
    base_digest: Option<[u8; 32]>,
    /// Valid length of the WAL.
    wal_len: u64,
    wal_file: Option<File>,
}

impl RaftNode {
    /// In memory only, for tests and non-persistent setups.
    pub fn new(id: NodeId, peers: Vec<NodeId>, cfg: Config) -> Self {
        Self::from_stable(id, peers, cfg, None, StableState::default())
    }

    /// Restores the state file and WAL when present. A damaged tail is cut back to the last
    /// complete frame: accepting a half-written frame would corrupt the log. Voters that differ
    /// from the recorded ones are recorded before the node takes part, so a change made while it
    /// was stopped counts too.
    pub fn new_persistent(
        id: NodeId,
        peers: Vec<NodeId>,
        cfg: Config,
        storage_path: PathBuf,
    ) -> Result<Self, String> {
        let mut loaded = load_state(&storage_path, cfg.max_entry_bytes)?;
        let recorded = loaded.state.voters.take();
        let mut node = Self::from_stable(id, peers, cfg, Some(storage_path), loaded.state);
        node.base_digest = loaded.base_digest;
        node.wal_len = loaded.wal_len;
        let voters = node.voters();
        if recorded.as_ref() != Some(&voters) {
            if let Some(recorded) = recorded {
                voters::check_voter_change(&recorded, &voters)?;
            }
            node.rewrite_state = true;
            node.persist()?;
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
        let mut node = Self {
            id,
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

    pub(crate) fn config(&self) -> &Config {
        &self.cfg
    }

    /// The longest election timeout: a follower that hears nothing from the leader for this
    /// long always starts an election. Peer liveness checks use the same bound so the two never
    /// disagree.
    pub fn election_timeout_ceiling(&self) -> u32 {
        self.cfg.election_base.max(2).saturating_mul(2)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn term(&self) -> u64 {
        self.current_term
    }

    /// `None` during an election.
    pub fn leader(&self) -> Option<NodeId> {
        self.leader_id
    }

    /// After full compaction, the snapshot index.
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

    /// 0 without a snapshot.
    pub fn snapshot_index(&self) -> u64 {
        self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index)
    }

    /// Log entries left after compaction.
    pub fn retained_log_len(&self) -> usize {
        self.log.len()
    }

    /// False under a fatal error even in the leader role: a leader that cannot persist would lose
    /// what it committed on restart.
    pub fn is_leader(&self) -> bool {
        self.role == Role::Leader && self.fatal.is_none()
    }

    pub fn fatal_error(&self) -> Option<&str> {
        self.fatal.as_deref()
    }

    /// Called when persistence fails. Continuing would break Raft's safety, so this node drops out
    /// and the rest form the quorum.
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

    /// A majority of the nodes, this one included.
    fn quorum(&self) -> usize {
        self.peers.len().div_ceil(2) + 1
    }

    /// Election jitter only; not for cryptography.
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

    /// The entries after `index`; empty when the snapshot covers some of them.
    fn log_after(&self, index: u64) -> &[LogEntry] {
        index
            .checked_sub(self.snapshot_index())
            .and_then(|skip| usize::try_from(skip).ok())
            .and_then(|skip| self.log.get(skip..))
            .unwrap_or_default()
    }

    /// The entries after `index` that one message takes.
    fn batch_after(&self, index: u64) -> impl Iterator<Item = &LogEntry> {
        let max = self.cfg.max_append_bytes();
        let mut bytes = 0;
        self.log_after(index).iter().take_while(move |entry| {
            bytes += entry.encoded_len();
            bytes <= max
        })
    }

    /// 0 for a compacted index, meaning unknown.
    fn term_at(&self, index: u64) -> u64 {
        match &self.snapshot {
            Some(snapshot) if snapshot.index == index => snapshot.term,
            _ => index
                .checked_sub(1)
                .and_then(|previous| self.log_after(previous).first())
                .map_or(0, |entry| entry.term),
        }
    }

    /// 0 for an index the log no longer holds, meaning unknown.
    pub fn entry_term(&self, index: u64) -> u64 {
        self.term_at(index)
    }

    /// After full compaction this is the snapshot term; returning 0 would let a node that missed
    /// committed entries win this node's vote.
    fn last_log_term(&self) -> u64 {
        self.term_at(self.last_index())
    }

    /// Counts heartbeat or election time. The caller ticks at a fixed interval; the state machine
    /// never reads the clock.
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

    /// `from` is the sender the transport authenticated; a message naming another leader or
    /// candidate is refused, or any node could impersonate the leader. A higher term turns this
    /// node into a follower, which is also how a partitioned old leader steps down.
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
            } => self.handle_append_resp(from, term, success, match_index),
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
mod tests {
    use super::*;

    #[test]
    /// Otherwise a node could impersonate another.
    fn message_identity_must_match_transport_sender() {
        let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());

        assert!(node
            .step(
                2,
                Msg::RequestVote {
                    term: 99,
                    candidate: 3,
                    last_log_index: 0,
                    last_log_term: 0,
                },
            )
            .is_empty());
        assert_eq!(node.term(), 0);
    }
}
