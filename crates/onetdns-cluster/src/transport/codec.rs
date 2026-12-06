//! Raft messages as bytes.

use crate::raft::{LogEntry, Msg, ENTRY_HEADER_LEN, MAX_APPEND_BYTES};

/// An AppendEntries that is full. A snapshot chunk is shorter.
pub(super) const MAX_MESSAGE: usize = 1 + 8 * 5 + 4 + MAX_APPEND_BYTES;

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
            put_len(&mut out, entries.len());
            for entry in entries {
                put_u64(&mut out, entry.term);
                put_u64(&mut out, entry.index);
                put_len(&mut out, entry.data.len());
                out.extend_from_slice(&entry.data);
            }
        }
        Msg::AppendEntriesResp {
            term,
            success,
            match_index,
        } => {
            out.push(4);
            put_u64(&mut out, *term);
            out.push(u8::from(*success));
            put_u64(&mut out, *match_index);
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
            put_len(&mut out, data.len());
            out.extend_from_slice(data);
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

/// The bytes come from an authenticated frame but are still untrusted: a node holding the cluster
/// secret may be faulty or compromised. Trailing bytes are refused, and what a message makes this
/// allocate stays in proportion to its length; the node checks entry counts and sizes.
pub fn decode_msg(bytes: &[u8]) -> Option<Msg> {
    let mut body = Body(bytes);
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
            let count = body.len()?;
            if count > body.0.len() / ENTRY_HEADER_LEN {
                return None;
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                entries.push(LogEntry {
                    term: body.u64()?,
                    index: body.u64()?,
                    data: body.data()?,
                });
            }
            Msg::AppendEntries {
                term,
                leader,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            }
        }
        4 => Msg::AppendEntriesResp {
            term: body.u64()?,
            success: body.flag()?,
            match_index: body.u64()?,
        },
        5 => Msg::InstallSnapshot {
            term: body.u64()?,
            leader: body.u64()?,
            last_included_index: body.u64()?,
            last_included_term: body.u64()?,
            offset: body.u64()?,
            done: body.flag()?,
            data: body.data()?,
        },
        6 => Msg::InstallSnapshotResp {
            term: body.u64()?,
            last_included_index: body.u64()?,
            next_offset: body.u64()?,
            installed: body.flag()?,
        },
        _ => return None,
    };
    body.0.is_empty().then_some(message)
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

/// What is left of a message.
struct Body<'a>(&'a [u8]);

impl Body<'_> {
    fn take(&mut self, len: usize) -> Option<&[u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn len(&mut self) -> Option<usize> {
        self.array()
            .and_then(|len| usize::try_from(u32::from_be_bytes(len)).ok())
    }

    fn data(&mut self) -> Option<Vec<u8>> {
        let len = self.len()?;
        Some(self.take(len)?.to_vec())
    }
}

#[cfg(test)]
mod tests;
