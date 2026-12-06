//! Raft messages as bytes.

use super::frame::MAX_RAFT_FRAME;
use crate::raft::{LogEntry, Msg, SNAPSHOT_CHUNK_BYTES};

const MAX_RAFT_ENTRIES: usize = 4096;

const MAX_RAFT_ENTRY_BYTES: usize = 256 * 1024;

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn get_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(u64::from_be_bytes(slice.try_into().ok()?))
}

fn get_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_be_bytes(slice.try_into().ok()?))
}

/// Empty when the message cannot be represented.
pub fn encode_msg(message: &Msg) -> Vec<u8> {
    try_encode_msg(message).unwrap_or_default()
}

/// `None` over the size limits.
pub(super) fn try_encode_msg(message: &Msg) -> Option<Vec<u8>> {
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
            put_u64(&mut out, *term);
            put_u64(&mut out, *candidate);
            put_u64(&mut out, *last_log_index);
            put_u64(&mut out, *last_log_term);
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
            if entries.len() > MAX_RAFT_ENTRIES {
                return None;
            }
            out.push(3);
            put_u64(&mut out, *term);
            put_u64(&mut out, *leader);
            put_u64(&mut out, *prev_log_index);
            put_u64(&mut out, *prev_log_term);
            put_u64(&mut out, *leader_commit);
            out.extend_from_slice(&u32::try_from(entries.len()).ok()?.to_be_bytes());
            for entry in entries {
                if entry.data.len() > MAX_RAFT_ENTRY_BYTES {
                    return None;
                }
                put_u64(&mut out, entry.term);
                put_u64(&mut out, entry.index);
                out.extend_from_slice(&u32::try_from(entry.data.len()).ok()?.to_be_bytes());
                out.extend_from_slice(&entry.data);
                if out.len() > MAX_RAFT_FRAME.saturating_sub(64) {
                    return None;
                }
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
            if data.len() > SNAPSHOT_CHUNK_BYTES {
                return None;
            }
            out.push(5);
            put_u64(&mut out, *term);
            put_u64(&mut out, *leader);
            put_u64(&mut out, *last_included_index);
            put_u64(&mut out, *last_included_term);
            put_u64(&mut out, *offset);
            out.push(u8::from(*done));
            out.extend_from_slice(&u32::try_from(data.len()).ok()?.to_be_bytes());
            out.extend_from_slice(data);
        }
        Msg::InstallSnapshotResp {
            term,
            last_included_index,
            next_offset,
            installed,
        } => {
            out.push(6);
            put_u64(&mut out, *term);
            put_u64(&mut out, *last_included_index);
            put_u64(&mut out, *next_offset);
            out.push(u8::from(*installed));
        }
    }
    Some(out)
}

/// The bytes come from an authenticated frame but are still untrusted: a node holding the cluster
/// secret may be faulty or compromised. Every count and size limit is checked and trailing bytes
/// are rejected.
pub fn decode_msg(bytes: &[u8]) -> Option<Msg> {
    if bytes.len() > MAX_RAFT_FRAME {
        return None;
    }
    let tag = *bytes.first()?;
    let mut pos = 1usize;
    let message = match tag {
        1 | 7 => {
            let term = get_u64(bytes, &mut pos)?;
            let candidate = get_u64(bytes, &mut pos)?;
            let last_log_index = get_u64(bytes, &mut pos)?;
            let last_log_term = get_u64(bytes, &mut pos)?;
            if tag == 1 {
                Msg::RequestVote {
                    term,
                    candidate,
                    last_log_index,
                    last_log_term,
                }
            } else {
                Msg::PreVote {
                    term,
                    candidate,
                    last_log_index,
                    last_log_term,
                }
            }
        }
        2 | 8 => {
            let term = get_u64(bytes, &mut pos)?;
            let raw = *bytes.get(pos)?;
            pos += 1;
            let granted = match raw {
                0 => false,
                1 => true,
                _ => return None,
            };
            if tag == 2 {
                Msg::RequestVoteResp { term, granted }
            } else {
                Msg::PreVoteResp { term, granted }
            }
        }
        3 => {
            let term = get_u64(bytes, &mut pos)?;
            let leader = get_u64(bytes, &mut pos)?;
            let prev_log_index = get_u64(bytes, &mut pos)?;
            let prev_log_term = get_u64(bytes, &mut pos)?;
            let leader_commit = get_u64(bytes, &mut pos)?;
            let count = get_u32(bytes, &mut pos)? as usize;
            if count > MAX_RAFT_ENTRIES || count > bytes.len().saturating_sub(pos) / 20 {
                return None;
            }
            let mut entries = Vec::with_capacity(count.min(256));
            let mut expected = prev_log_index.checked_add(1)?;
            for _ in 0..count {
                let entry_term = get_u64(bytes, &mut pos)?;
                let index = get_u64(bytes, &mut pos)?;
                let len = get_u32(bytes, &mut pos)? as usize;
                if len > MAX_RAFT_ENTRY_BYTES || index != expected {
                    return None;
                }
                expected = expected.checked_add(1)?;
                let end = pos.checked_add(len)?;
                let data = bytes.get(pos..end)?.to_vec();
                pos = end;
                entries.push(LogEntry {
                    term: entry_term,
                    index,
                    data,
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
        4 => {
            let term = get_u64(bytes, &mut pos)?;
            let raw = *bytes.get(pos)?;
            pos += 1;
            let success = match raw {
                0 => false,
                1 => true,
                _ => return None,
            };
            Msg::AppendEntriesResp {
                term,
                success,
                match_index: get_u64(bytes, &mut pos)?,
            }
        }
        5 => {
            let term = get_u64(bytes, &mut pos)?;
            let leader = get_u64(bytes, &mut pos)?;
            let last_included_index = get_u64(bytes, &mut pos)?;
            let last_included_term = get_u64(bytes, &mut pos)?;
            let offset = get_u64(bytes, &mut pos)?;
            let raw_done = *bytes.get(pos)?;
            pos += 1;
            let done = match raw_done {
                0 => false,
                1 => true,
                _ => return None,
            };
            let len = get_u32(bytes, &mut pos)? as usize;
            if len > SNAPSHOT_CHUNK_BYTES {
                return None;
            }
            let end = pos.checked_add(len)?;
            let data = bytes.get(pos..end)?.to_vec();
            pos = end;
            Msg::InstallSnapshot {
                term,
                leader,
                last_included_index,
                last_included_term,
                offset,
                data,
                done,
            }
        }
        6 => {
            let term = get_u64(bytes, &mut pos)?;
            let last_included_index = get_u64(bytes, &mut pos)?;
            let next_offset = get_u64(bytes, &mut pos)?;
            let raw_installed = *bytes.get(pos)?;
            pos += 1;
            let installed = match raw_installed {
                0 => false,
                1 => true,
                _ => return None,
            };
            Msg::InstallSnapshotResp {
                term,
                last_included_index,
                next_offset,
                installed,
            }
        }
        _ => return None,
    };
    (pos == bytes.len()).then_some(message)
}

#[cfg(test)]
mod tests;
