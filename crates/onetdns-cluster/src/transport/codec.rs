use super::frame::MAX_MESSAGE;
use crate::raft::bytes::{put_bytes, put_entries, put_u64, Reader, ENTRY_HEADER_LEN};
use crate::raft::Msg;

const APPEND_FIELDS: usize = 1 + 8 * 5 + 4;

pub(crate) const PART_BYTES: usize = MAX_MESSAGE - APPEND_FIELDS - ENTRY_HEADER_LEN;

pub fn encode_msg(message: &Msg) -> Vec<u8> {
    let mut out = Vec::new();
    match message {
        Msg::RequestVote {
            term,
            candidate,
            last_log_index,
            last_log_term,
        }
        | Msg::PreVote {
            term,
            candidate,
            last_log_index,
            last_log_term,
        } => {
            out.push(if matches!(message, Msg::PreVote { .. }) {
                7
            } else {
                1
            });
            for value in [term, candidate, last_log_index, last_log_term] {
                put_u64(&mut out, *value);
            }
        }
        Msg::RequestVoteResp { term, granted } | Msg::PreVoteResp { term, granted } => {
            out.push(if matches!(message, Msg::PreVoteResp { .. }) {
                8
            } else {
                2
            });
            put_u64(&mut out, *term);
            out.push(u8::from(*granted));
        }
        Msg::AppendEntries {
            term,
            leader,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
        } => {
            out.push(3);
            for value in [term, leader, prev_log_index, prev_log_term, leader_commit] {
                put_u64(&mut out, *value);
            }
            put_entries(&mut out, entries);
        }
        Msg::AppendEntriesResp {
            term,
            success,
            match_index,
            capacity,
            listed,
        } => {
            out.push(4);
            put_u64(&mut out, *term);
            out.push(u8::from(*success));
            put_u64(&mut out, *match_index);
            put_u64(&mut out, *capacity);
            put_u64(&mut out, *listed);
        }
        Msg::InstallSnapshot {
            term,
            leader,
            last_included_index,
            last_included_term,
            offset,
            data,
            done,
        } => {
            out.push(5);
            for value in [
                term,
                leader,
                last_included_index,
                last_included_term,
                offset,
            ] {
                put_u64(&mut out, *value);
            }
            out.push(u8::from(*done));
            put_bytes(&mut out, data);
        }
        Msg::InstallSnapshotResp {
            term,
            last_included_index,
            next_offset,
            installed,
        } => {
            out.push(6);
            for value in [term, last_included_index, next_offset] {
                put_u64(&mut out, *value);
            }
            out.push(u8::from(*installed));
        }
    }
    out
}

/// A node that holds the secret may still be faulty or taken over.
pub fn decode_msg(bytes: &[u8]) -> Option<Msg> {
    let mut body = Reader::new(bytes);
    let message = match body.u8()? {
        1 => Msg::RequestVote {
            term: body.u64()?,
            candidate: body.u64()?,
            last_log_index: body.u64()?,
            last_log_term: body.u64()?,
        },
        7 => Msg::PreVote {
            term: body.u64()?,
            candidate: body.u64()?,
            last_log_index: body.u64()?,
            last_log_term: body.u64()?,
        },
        2 => Msg::RequestVoteResp {
            term: body.u64()?,
            granted: body.flag()?,
        },
        8 => Msg::PreVoteResp {
            term: body.u64()?,
            granted: body.flag()?,
        },
        3 => {
            let term = body.u64()?;
            let leader = body.u64()?;
            let prev_log_index = body.u64()?;
            let prev_log_term = body.u64()?;
            let leader_commit = body.u64()?;
            Msg::AppendEntries {
                term,
                leader,
                prev_log_index,
                prev_log_term,
                entries: body.entries()?,
                leader_commit,
            }
        }
        4 => Msg::AppendEntriesResp {
            term: body.u64()?,
            success: body.flag()?,
            match_index: body.u64()?,
            capacity: body.u64()?,
            listed: body.u64()?,
        },
        5 => Msg::InstallSnapshot {
            term: body.u64()?,
            leader: body.u64()?,
            last_included_index: body.u64()?,
            last_included_term: body.u64()?,
            offset: body.u64()?,
            done: body.flag()?,
            data: body.bytes()?.to_vec(),
        },
        6 => Msg::InstallSnapshotResp {
            term: body.u64()?,
            last_included_index: body.u64()?,
            next_offset: body.u64()?,
            installed: body.flag()?,
        },
        _ => return None,
    };
    body.is_empty().then_some(message)
}

#[cfg(test)]
#[path = "../../tests/unit/transport/codec.rs"]
mod tests;
