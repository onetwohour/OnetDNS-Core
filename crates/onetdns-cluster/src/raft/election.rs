//! Leader election with pre-vote: the election timer, the vote handlers, and taking office.

use std::collections::HashSet;

use super::{LogEntry, Msg, NodeId, Output, Peer, RaftNode, Role};

impl RaftNode {
    /// The jitter is required: nodes that start elections together split the vote, and terms climb
    /// without a leader.
    pub(super) fn reset_election_timeout(&mut self) {
        let base = self.cfg.election_base.max(2);
        let jitter = (self.next_random() % u64::from(base)) as u32;
        self.election_timeout = base.saturating_add(jitter).max(2);
        self.election_elapsed = 0;
    }

    /// Raises the term only once a majority says an election could win. A node cut off from the
    /// others would otherwise raise it every timeout and unseat the leader when it comes back.
    pub(super) fn start_pre_vote(&mut self) -> Vec<Output> {
        if self.quorum() == 1 {
            return self.start_election();
        }
        let Some(term) = self.current_term.checked_add(1) else {
            self.fail_stop("Raft term overflowed");
            return Vec::new();
        };
        if let Some(leader) = self.leader_id.take() {
            onetdns_core::info!(
                event = "raft.leader_lost",
                node = self.id,
                leader = leader,
                term = self.current_term,
                "Lost contact with the Raft leader; checking whether an election can win"
            );
        }
        self.reset_election_timeout();
        self.pre_votes = Some((term, HashSet::from([self.id])));
        let msg = Msg::PreVote {
            term,
            candidate: self.id,
            last_log_index: self.last_index(),
            last_log_term: self.last_log_term(),
        };
        self.peers
            .iter()
            .map(|peer| Output {
                to: peer.id,
                msg: msg.clone(),
            })
            .collect()
    }

    /// Persists the new term and self-vote before asking: otherwise a restarted node could vote for
    /// another candidate in the same term.
    fn start_election(&mut self) -> Vec<Output> {
        let Some(next_term) = self.current_term.checked_add(1) else {
            self.fail_stop("Raft term overflowed");
            return Vec::new();
        };
        self.pre_votes = None;
        self.current_term = next_term;
        self.role = Role::Candidate;
        onetdns_core::info!(
            event = "raft.election_started",
            node = self.id,
            term = self.current_term,
            "Starting Raft leader election"
        );
        self.voted_for = Some(self.id);
        self.leader_id = None;
        self.votes.clear();
        self.votes.insert(self.id);
        self.reset_election_timeout();
        if self.persist().is_err() {
            return Vec::new();
        }

        if self.quorum() == 1 {
            return self.become_leader();
        }
        let msg = Msg::RequestVote {
            term: self.current_term,
            candidate: self.id,
            last_log_index: self.last_index(),
            last_log_term: self.last_log_term(),
        };
        self.peers
            .iter()
            .map(|peer| Output {
                to: peer.id,
                msg: msg.clone(),
            })
            .collect()
    }

    /// Appends a no-op, which commits what earlier leaders left once it is replicated, and sends it.
    fn become_leader(&mut self) -> Vec<Output> {
        self.role = Role::Leader;
        onetdns_core::info!(
            event = "raft.leader_elected",
            node = self.id,
            term = self.current_term,
            "Elected Raft leader"
        );
        self.leader_id = Some(self.id);
        let Some(noop_index) = self.last_index().checked_add(1) else {
            self.fail_stop("Raft leader no-op index overflowed");
            return Vec::new();
        };
        let no_op = LogEntry {
            term: self.current_term,
            index: noop_index,
            data: Vec::new(),
        };
        if !self.log_has_room(&no_op) {
            self.fail_stop("The Raft log has no room for the leader no-op entry");
            return Vec::new();
        }
        // Peers may have replaced what they acknowledged in an earlier term of this node.
        for peer in &mut self.peers {
            *peer = Peer {
                next: noop_index,
                ..Peer::new(peer.id)
            };
        }
        self.log.push(no_op);
        self.advance_commit();
        if self.persist().is_err() {
            return Vec::new();
        }
        self.election_elapsed = 0;
        self.heartbeat_elapsed = 0;
        self.broadcast_append()
    }

    /// A leader that no majority answers cannot commit, and its heartbeats would keep the others
    /// from electing one that can.
    pub(super) fn check_quorum(&mut self) {
        let heard = self.peers.iter().filter(|peer| peer.heard).count() + 1;
        if heard < self.quorum() {
            onetdns_core::warn!(
                event = "raft.quorum_lost",
                node = self.id,
                term = self.current_term,
                heard = heard,
                "Too few nodes answer; stepping down as Raft leader"
            );
            self.role = Role::Follower;
            self.leader_id = None;
            self.reset_election_timeout();
            return;
        }
        self.election_elapsed = 0;
        for peer in &mut self.peers {
            peer.heard = false;
        }
    }

    /// Votes only for a candidate whose log is at least as up to date; this keeps committed entries
    /// from being lost.
    pub(super) fn handle_request_vote(
        &mut self,
        term: u64,
        candidate: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    ) -> Vec<Output> {
        let mut granted = false;
        if term == self.current_term
            && self.voted_for.is_none_or(|voted| voted == candidate)
            && log_up_to_date(
                last_log_term,
                last_log_index,
                self.last_log_term(),
                self.last_index(),
            )
        {
            granted = true;
            self.voted_for = Some(candidate);
            self.reset_election_timeout();
            if self.persist().is_err() {
                return Vec::new();
            }
        }
        vec![Output {
            to: candidate,
            msg: Msg::RequestVoteResp {
                term: self.current_term,
                granted,
            },
        }]
    }

    pub(super) fn handle_vote_resp(
        &mut self,
        from: NodeId,
        term: u64,
        granted: bool,
    ) -> Vec<Output> {
        if self.role != Role::Candidate || term != self.current_term {
            return Vec::new();
        }
        if granted {
            self.votes.insert(from);
            if self.votes.len() >= self.quorum() {
                return self.become_leader();
            }
        }
        Vec::new()
    }

    /// Changes no state. Refused while this node still hears a leader, so a node that lost only
    /// its own link to the leader cannot unseat it.
    pub(super) fn handle_pre_vote(
        &self,
        term: u64,
        candidate: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    ) -> Vec<Output> {
        let hears_leader = self.role == Role::Leader
            || (self.leader_id.is_some() && self.election_elapsed < self.cfg.election_base);
        let granted = term > self.current_term
            && !hears_leader
            && log_up_to_date(
                last_log_term,
                last_log_index,
                self.last_log_term(),
                self.last_index(),
            );
        vec![Output {
            to: candidate,
            msg: Msg::PreVoteResp {
                term: if granted { term } else { self.current_term },
                granted,
            },
        }]
    }

    pub(super) fn handle_pre_vote_resp(
        &mut self,
        from: NodeId,
        term: u64,
        granted: bool,
    ) -> Vec<Output> {
        let quorum = self.quorum();
        let Some((asked, grants)) = self.pre_votes.as_mut() else {
            return Vec::new();
        };
        if !granted || term != *asked || self.role == Role::Leader {
            return Vec::new();
        }
        grants.insert(from);
        if grants.len() >= quorum {
            return self.start_election();
        }
        Vec::new()
    }
}

/// Compares terms first, then length; the other order would call a short log with a newer term
/// out of date.
fn log_up_to_date(candidate_term: u64, candidate_index: u64, my_term: u64, my_index: u64) -> bool {
    candidate_term > my_term || (candidate_term == my_term && candidate_index >= my_index)
}

#[cfg(test)]
#[path = "../../tests/unit/raft/election.rs"]
mod tests;
