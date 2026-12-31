use std::collections::HashSet;

use super::{Kind, LogEntry, Msg, NodeId, Output, Peer, RaftNode, Role};

impl RaftNode {
    /// Nodes that start elections together split the vote.
    pub(super) fn reset_election_timeout(&mut self) {
        let base = self.cfg.election_base.max(2);
        let jitter = (self.next_random() % u64::from(base)) as u32;
        self.election_timeout = base.saturating_add(jitter).max(2);
        self.election_elapsed = 0;
    }

    /// A node cut off from the rest would raise its term each timeout and unseat the leader.
    pub(super) fn start_pre_vote(&mut self) -> Vec<Output> {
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
        if !self.is_voter(self.id) {
            return Vec::new();
        }
        if self.votes_to_win() == 1 {
            return self.start_election();
        }
        self.pre_votes = Some((term, HashSet::from([self.id])));
        self.ask_voters(&Msg::PreVote {
            term,
            candidate: self.id,
            last_log_index: self.last_index(),
            last_log_term: self.last_log_term(),
        })
    }

    fn ask_voters(&self, msg: &Msg) -> Vec<Output> {
        let voting = self.peers.iter().filter(|peer| self.is_voter(peer.id));
        voting
            .map(|peer| Output {
                to: peer.id,
                msg: msg.clone(),
            })
            .collect()
    }

    /// On disk before asking, or a restarted node could vote twice in the term.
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

        if self.votes_to_win() == 1 {
            return self.become_leader();
        }
        self.ask_voters(&Msg::RequestVote {
            term: self.current_term,
            candidate: self.id,
            last_log_index: self.last_index(),
            last_log_term: self.last_log_term(),
        })
    }

    fn become_leader(&mut self) -> Vec<Output> {
        self.role = Role::Leader;
        onetdns_core::info!(
            event = "raft.leader_elected",
            node = self.id,
            term = self.current_term,
            "Elected Raft leader"
        );
        self.leader_id = Some(self.id);
        let Some(first) = self.last_index().checked_add(1) else {
            self.fail_stop("The Raft log index overflowed");
            return Vec::new();
        };
        let voters = LogEntry {
            term: self.current_term,
            index: first,
            kind: Kind::Voters,
            data: self.voters_data().to_vec(),
        };
        if !self.log_has_room(std::slice::from_ref(&voters)) {
            self.fail_stop("The Raft log has no room for the first entry of a leader");
            return Vec::new();
        }
        // Peers may have replaced what they acknowledged in an earlier term of this node.
        for peer in &mut self.peers {
            *peer = Peer {
                next: first,
                capacity: peer.capacity,
                ..Peer::new(peer.id)
            };
        }
        self.log.push(voters);
        self.advance_commit();
        if self.persist().is_err() {
            return Vec::new();
        }
        self.election_elapsed = 0;
        self.heartbeat_elapsed = 0;
        self.broadcast_append()
    }

    /// The heartbeats of a leader without a majority would keep others from electing one.
    pub(super) fn check_quorum(&mut self) {
        let answers = |id| id == self.id || self.peer(id).is_some_and(|peer| peer.heard);
        let heard = self.voters().filter(|&id| answers(id)).count();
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
        if granted && self.is_voter(from) {
            self.votes.insert(from);
            if self.votes.len() >= self.votes_to_win() {
                return self.become_leader();
            }
        }
        Vec::new()
    }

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
        let (needed, votes) = (self.votes_to_win(), self.is_voter(from));
        let Some((asked, grants)) = self.pre_votes.as_mut() else {
            return Vec::new();
        };
        if !granted || !votes || term != *asked || self.role == Role::Leader {
            return Vec::new();
        }
        grants.insert(from);
        if grants.len() >= needed {
            return self.start_election();
        }
        Vec::new()
    }
}

fn log_up_to_date(candidate_term: u64, candidate_index: u64, my_term: u64, my_index: u64) -> bool {
    candidate_term > my_term || (candidate_term == my_term && candidate_index >= my_index)
}

#[cfg(test)]
#[path = "../../tests/unit/raft/election.rs"]
mod tests;
