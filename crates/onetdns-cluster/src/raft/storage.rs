//! The node's durable state: a state file, and a WAL of the changes since it. WAL frames chain by
//! hash from the state file, so a frame left from an older state file is never replayed.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{
    LogEntry, NodeId, RaftNode, Snapshot, MAX_ENTRY_BYTES, MAX_LOG_ENTRIES, MAX_SNAPSHOT_BYTES,
};

/// The last byte versions the format.
const STATE_MAGIC: &[u8; 12] = b"ONETRAFT\0\0\0\x01";

const WAL_MAGIC: &[u8; 12] = b"ONETRAFTWAL1";

/// Magic, then a 32-byte integrity hash.
const WAL_HEADER_LEN: usize = 12 + 32;

/// A shorter frame body is truncated.
const MIN_WAL_FRAME_BODY: usize = 8 + 1 + 8 + 8 + 8 + 8 + 8 + 4;

/// Past this the WAL folds into the state file.
const MAX_WAL_BYTES: usize = 4 * 1024 * 1024;

/// Keeps a damaged file from forcing a huge allocation.
const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;

/// State that must survive a restart.
#[derive(Default)]
pub(super) struct StableState {
    pub(super) current_term: u64,
    pub(super) voted_for: Option<NodeId>,
    pub(super) log: Vec<LogEntry>,
    pub(super) commit_index: u64,
    pub(super) last_applied: u64,

    /// Grows on every start; the transport's replay window builds on it.
    pub(super) boot_counter: u64,
    pub(super) snapshot: Option<Snapshot>,
}

/// Borrows the stable state without copying it.
struct StableView<'a> {
    current_term: u64,
    voted_for: Option<NodeId>,
    log: &'a [LogEntry],
    commit_index: u64,
    last_applied: u64,
    boot_counter: u64,
    snapshot: Option<&'a Snapshot>,
}

impl StableState {
    #[cfg(test)]
    fn view(&self) -> StableView<'_> {
        StableView {
            current_term: self.current_term,
            voted_for: self.voted_for,
            log: &self.log,
            commit_index: self.commit_index,
            last_applied: self.last_applied,
            boot_counter: self.boot_counter,
            snapshot: self.snapshot.as_ref(),
        }
    }
}

pub(super) struct LoadedState {
    pub(super) state: StableState,
    /// Hash of the state file body; the WAL frame chain starts from it.
    pub(super) base_digest: Option<[u8; 32]>,

    /// WAL length that produced this state.
    pub(super) wal_len: u64,
}

impl RaftNode {
    /// On failure stops the node and returns false: a node that cannot keep its state must not
    /// take part.
    pub(super) fn persist(&mut self) -> bool {
        let Some(path) = self.storage_path.clone() else {
            return true;
        };
        if let Err(error) = self.persist_at(&path) {
            self.fail_stop(format!("Could not save Raft state to disk: {error}"));
            return false;
        }
        true
    }

    fn stable_view(&self) -> StableView<'_> {
        StableView {
            current_term: self.current_term,
            voted_for: self.voted_for,
            log: &self.log,
            commit_index: self.commit_index,
            last_applied: self.last_applied,
            boot_counter: self.boot_counter,
            snapshot: self.snapshot.as_ref(),
        }
    }

    /// Appends the change to the WAL, or rewrites the whole state file once the WAL is over budget
    /// or the snapshot changed. Rewriting the full log every time would cost in proportion to its
    /// length.
    fn persist_at(&mut self, path: &Path) -> Result<(), String> {
        let truncate_to = self.durable_log_len.min(self.log.len());
        let frame = encode_wal_frame(&self.stable_view(), truncate_to)?;
        let compact = self.snapshot_dirty
            || self.base_digest.is_none()
            || self.wal_len.saturating_add(frame.len() as u64) > MAX_WAL_BYTES as u64;
        if compact {
            self.wal_file = None;
            let digest = store_state(path, &self.stable_view())?;

            reset_wal(&wal_path(path), &digest)?;
            self.wal_len = WAL_HEADER_LEN as u64;
            self.base_digest = Some(digest);
            self.snapshot_dirty = false;
        } else {
            self.append_wal_frame(path, &frame)?;
        }
        self.durable_log_len = self.log.len();
        Ok(())
    }

    /// Cuts the file back to the known length first, dropping a half frame left by a crash before
    /// fsync.
    fn append_wal_frame(&mut self, path: &Path, frame: &[u8]) -> Result<(), String> {
        let wal = wal_path(path);
        if self.wal_file.is_none() {
            if self.wal_len < WAL_HEADER_LEN as u64 {
                let digest = self
                    .base_digest
                    .ok_or("Creating the Raft log file needs the fingerprint of the base state")?;
                reset_wal(&wal, &digest)?;
                self.wal_len = WAL_HEADER_LEN as u64;
            }

            let on_disk = fs::metadata(&wal)
                .map_err(|error| format!("Could not read Raft WAL metadata: {error}"))?
                .len();
            if on_disk > self.wal_len {
                let repair = OpenOptions::new()
                    .write(true)
                    .open(&wal)
                    .map_err(|error| format!("Could not open the Raft WAL: {error}"))?;
                repair.set_len(self.wal_len).map_err(|error| {
                    format!("Could not truncate the end of the Raft WAL: {error}")
                })?;
                repair.sync_all().map_err(|error| {
                    format!("Could not fsync the Raft WAL after truncation: {error}")
                })?;
            }
            let file = OpenOptions::new()
                .append(true)
                .open(&wal)
                .map_err(|error| format!("Could not open the Raft WAL for appending: {error}"))?;
            self.wal_file = Some(file);
        }
        let file = self.wal_file.as_mut().ok_or("No Raft WAL file handle")?;
        let write = file
            .write_all(frame)
            .map_err(|error| format!("Could not write the Raft WAL: {error}"))
            .and_then(|()| {
                file.sync_all()
                    .map_err(|error| format!("Could not fsync the Raft WAL: {error}"))
            });
        if let Err(error) = write {
            self.wal_file = None;
            return Err(error);
        }
        self.wal_len = self.wal_len.saturating_add(frame.len() as u64);
        Ok(())
    }

    /// The transport's replay window keys on this number; it must never go back across restarts,
    /// or frames from an old session would be accepted again.
    pub fn next_boot_session(&mut self) -> Result<u64, String> {
        let next = self
            .boot_counter
            .max(onetdns_core::unix_now_ns())
            .checked_add(1)
            .ok_or("Raft session counter overflowed")?;
        self.boot_counter = next;
        if !self.persist() {
            return Err(self
                .fatal
                .clone()
                .unwrap_or_else(|| "Could not save the Raft session counter to disk".into()));
        }
        Ok(next)
    }
}

fn encode_state(state: &StableView) -> Result<Vec<u8>, String> {
    let snapshot_index = state.snapshot.map_or(0, |snapshot| snapshot.index);
    let snapshot_term = state.snapshot.map_or(0, |snapshot| snapshot.term);
    let snapshot_data = state
        .snapshot
        .map_or_else(|| [].as_slice(), |snapshot| snapshot.data.as_slice());
    let Some(last_index) = snapshot_index.checked_add(state.log.len() as u64) else {
        return Err("Raft persistent state log index is out of range".into());
    };
    if state.log.len() > MAX_LOG_ENTRIES
        || state.commit_index > last_index
        || state.last_applied < snapshot_index
        || snapshot_data.len() > MAX_SNAPSHOT_BYTES
        || (snapshot_index == 0) != snapshot_data.is_empty()
        || (snapshot_index == 0) != (snapshot_term == 0)
    {
        return Err("Raft persistent state has an invalid value range".into());
    }
    if state.last_applied > state.commit_index {
        return Err("The last applied Raft log index is greater than the committed index".into());
    }
    let mut out = Vec::new();
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&state.current_term.to_be_bytes());
    match state.voted_for {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(&id.to_be_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    out.extend_from_slice(&state.commit_index.to_be_bytes());
    out.extend_from_slice(&state.last_applied.to_be_bytes());
    out.extend_from_slice(&state.boot_counter.to_be_bytes());
    out.extend_from_slice(&snapshot_index.to_be_bytes());
    out.extend_from_slice(&snapshot_term.to_be_bytes());
    out.extend_from_slice(&(snapshot_data.len() as u32).to_be_bytes());
    out.extend_from_slice(snapshot_data);
    out.extend_from_slice(&(state.log.len() as u32).to_be_bytes());
    for (position, entry) in state.log.iter().enumerate() {
        let expected = snapshot_index + position as u64 + 1;
        if entry.index != expected || entry.data.len() > MAX_ENTRY_BYTES {
            return Err("Invalid Raft log index or entry size".into());
        }
        out.extend_from_slice(&entry.term.to_be_bytes());
        out.extend_from_slice(&entry.index.to_be_bytes());
        out.extend_from_slice(&(entry.data.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.data);
        if out.len() > MAX_STATE_BYTES.saturating_sub(32) {
            return Err("Raft state file exceeds the size limit".into());
        }
    }
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Treats the file as untrusted: every length is checked against a cap, so a damaged or edited
/// file cannot force a huge allocation or a panic.
fn decode_state(bytes: &[u8]) -> Result<StableState, String> {
    if bytes.len() < STATE_MAGIC.len() + 8 + 9 + 8 + 8 + 8 + 8 + 8 + 4 + 4 + 32
        || bytes.len() > MAX_STATE_BYTES
    {
        return Err("Invalid Raft state file size".into());
    }
    let (body, stored_digest) = bytes.split_at(bytes.len() - 32);
    let actual = Sha256::digest(body);
    if actual.as_slice() != stored_digest {
        return Err("Raft state file checksum mismatch".into());
    }
    let mut pos = 0usize;
    if body.get(..STATE_MAGIC.len()) != Some(STATE_MAGIC.as_slice()) {
        return Err(
            "Raft state file identifier or version does not match the current format".into(),
        );
    }
    pos += STATE_MAGIC.len();
    let current_term = take_u64(body, &mut pos)?;
    let vote_flag = *body.get(pos).ok_or("Raft vote state is missing")?;
    pos += 1;
    let vote_id = take_u64(body, &mut pos)?;
    let voted_for = match vote_flag {
        0 => None,
        1 => Some(vote_id),
        _ => return Err("Invalid Raft vote state".into()),
    };
    let commit_index = take_u64(body, &mut pos)?;
    let last_applied = take_u64(body, &mut pos)?;
    let boot_counter = take_u64(body, &mut pos)?;
    let snapshot_index = take_u64(body, &mut pos)?;
    let snapshot_term = take_u64(body, &mut pos)?;
    let snapshot_len = take_u32(body, &mut pos)? as usize;
    if snapshot_len > MAX_SNAPSHOT_BYTES
        || (snapshot_index == 0) != (snapshot_len == 0)
        || (snapshot_index == 0) != (snapshot_term == 0)
    {
        return Err("Malformed Raft snapshot".into());
    }
    let snapshot_end = pos
        .checked_add(snapshot_len)
        .ok_or("Could not compute the Raft snapshot length")?;
    let snapshot_data = body
        .get(pos..snapshot_end)
        .ok_or("Raft snapshot data is truncated")?
        .to_vec();
    pos = snapshot_end;
    let count = take_u32(body, &mut pos)? as usize;
    if count > MAX_LOG_ENTRIES {
        return Err("Raft log entry exceeds the size limit".into());
    }
    let mut log = Vec::with_capacity(count.min(4096));
    for position in 0..count {
        let term = take_u64(body, &mut pos)?;
        let index = take_u64(body, &mut pos)?;
        let len = take_u32(body, &mut pos)? as usize;
        if index != snapshot_index + position as u64 + 1 || len > MAX_ENTRY_BYTES {
            return Err("Malformed Raft log".into());
        }
        let end = pos
            .checked_add(len)
            .ok_or("Could not compute the Raft log entry length")?;
        let data = body
            .get(pos..end)
            .ok_or("Raft log data is truncated")?
            .to_vec();
        pos = end;
        log.push(LogEntry { term, index, data });
    }
    let last_index = snapshot_index
        .checked_add(count as u64)
        .ok_or("Last Raft log index is out of range")?;
    if pos != body.len()
        || commit_index > last_index
        || last_applied > commit_index
        || last_applied < snapshot_index
    {
        return Err("Raft state file has trailing data or an out-of-range value".into());
    }
    Ok(StableState {
        current_term,
        voted_for,
        log,
        commit_index,
        last_applied,
        boot_counter,
        snapshot: (snapshot_index != 0).then_some(Snapshot {
            index: snapshot_index,
            term: snapshot_term,
            data: snapshot_data,
        }),
    })
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let end = pos
        .checked_add(8)
        .ok_or("Could not compute where to read a 64-bit value in the Raft state file")?;
    let slice = bytes.get(*pos..end).ok_or("Raft state data is truncated")?;
    *pos = end;
    Ok(u64::from_be_bytes(slice.try_into().map_err(|_| {
        "Malformed 64-bit value in the Raft state file"
    })?))
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let end = pos
        .checked_add(4)
        .ok_or("Could not compute where to read a 32-bit value in the Raft state file")?;
    let slice = bytes.get(*pos..end).ok_or("Raft state data is truncated")?;
    *pos = end;
    Ok(u32::from_be_bytes(slice.try_into().map_err(|_| {
        "Malformed 32-bit value in the Raft state file"
    })?))
}

fn wal_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("raft.state");
    path.with_file_name(format!("{name}.wal"))
}

/// Only entries past `truncate_to` go into the frame; the rest are already written.
fn encode_wal_frame(state: &StableView, truncate_to: usize) -> Result<Vec<u8>, String> {
    if truncate_to > state.log.len() || state.log.len() > MAX_LOG_ENTRIES {
        return Err("Invalid Raft WAL frame range".into());
    }
    let mut body = Vec::new();
    body.extend_from_slice(&state.current_term.to_be_bytes());
    match state.voted_for {
        Some(id) => {
            body.push(1);
            body.extend_from_slice(&id.to_be_bytes());
        }
        None => {
            body.push(0);
            body.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    body.extend_from_slice(&state.commit_index.to_be_bytes());
    body.extend_from_slice(&state.last_applied.to_be_bytes());
    body.extend_from_slice(&state.boot_counter.to_be_bytes());
    body.extend_from_slice(&(truncate_to as u64).to_be_bytes());
    let entries = &state.log[truncate_to..];
    let snapshot_index = state.snapshot.map_or(0, |snapshot| snapshot.index);
    body.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (position, entry) in entries.iter().enumerate() {
        let expected = snapshot_index + truncate_to as u64 + position as u64 + 1;
        if entry.index != expected || entry.data.len() > MAX_ENTRY_BYTES {
            return Err("Invalid Raft WAL entry index or size".into());
        }
        body.extend_from_slice(&entry.term.to_be_bytes());
        body.extend_from_slice(&entry.index.to_be_bytes());
        body.extend_from_slice(&(entry.data.len() as u32).to_be_bytes());
        body.extend_from_slice(&entry.data);
    }
    let mut out = Vec::with_capacity(4 + body.len() + 32);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&Sha256::digest(&body));
    Ok(out)
}

/// Called in order while restoring.
fn apply_wal_frame(state: &mut StableState, body: &[u8]) -> Result<(), String> {
    let mut pos = 0usize;
    let current_term = take_u64(body, &mut pos)?;
    let vote_flag = *body.get(pos).ok_or("Raft WAL vote state is missing")?;
    pos += 1;
    let vote_id = take_u64(body, &mut pos)?;
    let voted_for = match vote_flag {
        0 => None,
        1 => Some(vote_id),
        _ => return Err("Invalid vote state in the Raft log file".into()),
    };
    let commit_index = take_u64(body, &mut pos)?;
    let last_applied = take_u64(body, &mut pos)?;
    let boot_counter = take_u64(body, &mut pos)?;
    let truncate_to = take_u64(body, &mut pos)? as usize;
    let count = take_u32(body, &mut pos)? as usize;

    if current_term < state.current_term
        || commit_index < state.commit_index
        || last_applied < state.last_applied
        || last_applied > commit_index
        || boot_counter < state.boot_counter
    {
        return Err("Raft WAL is not monotonic".into());
    }

    if current_term == state.current_term {
        if let Some(prev) = state.voted_for {
            if voted_for != Some(prev) {
                return Err("Raft WAL changed the vote within the same term".into());
            }
        }
    }
    let snapshot_index = state.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
    let truncate_index = snapshot_index.saturating_add(truncate_to as u64);
    if truncate_to > state.log.len() || truncate_index < state.commit_index {
        return Err("Invalid Raft WAL truncate range".into());
    }
    let final_len = truncate_to
        .checked_add(count)
        .ok_or("Raft WAL log length overflowed")?;
    let final_index = snapshot_index
        .checked_add(final_len as u64)
        .ok_or("Last Raft WAL log index is out of range")?;
    if final_len > MAX_LOG_ENTRIES || commit_index > final_index || last_applied < snapshot_index {
        return Err("Invalid Raft WAL log range".into());
    }
    state.log.truncate(truncate_to);
    for position in 0..count {
        let term = take_u64(body, &mut pos)?;
        let index = take_u64(body, &mut pos)?;
        let len = take_u32(body, &mut pos)? as usize;
        if index != snapshot_index + truncate_to as u64 + position as u64 + 1
            || len > MAX_ENTRY_BYTES
        {
            return Err("Malformed Raft WAL entry".into());
        }
        let end = pos.checked_add(len).ok_or("Raft WAL length overflowed")?;
        let data = body
            .get(pos..end)
            .ok_or("Raft WAL data is truncated")?
            .to_vec();
        pos = end;
        state.log.push(LogEntry { term, index, data });
    }
    if pos != body.len() {
        return Err("Trailing data remains at the end of the Raft log file".into());
    }
    state.current_term = current_term;
    state.voted_for = voted_for;
    state.commit_index = commit_index;
    state.last_applied = last_applied;
    state.boot_counter = boot_counter;
    Ok(())
}

/// Each frame carries the hash of everything before it. Replay stops where the chain breaks and
/// keeps what came before, which drops partial and forged frames. A WAL whose chain does not
/// start at `base_digest` belongs to another state file and is ignored. Returns the valid length;
/// the caller cuts the rest.
fn load_wal(path: &Path, base_digest: &[u8; 32], state: &mut StableState) -> Result<u64, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("Could not open {}: {error}", path.display())),
    };
    let bytes = onetdns_core::fs::read_limited(file, MAX_WAL_BYTES as u64).map_err(|error| {
        if error.kind() == std::io::ErrorKind::FileTooLarge {
            "Raft WAL file is too large".to_string()
        } else {
            format!("Could not read the Raft WAL: {error}")
        }
    })?;

    if bytes.len() < WAL_HEADER_LEN || &bytes[..WAL_MAGIC.len()] != WAL_MAGIC {
        return Err("Raft WAL header is corrupted".into());
    }
    if &bytes[WAL_MAGIC.len()..WAL_HEADER_LEN] != base_digest {
        return Ok(0);
    }
    let mut pos = WAL_HEADER_LEN;
    let mut valid = pos as u64;
    while pos < bytes.len() {
        let length_end = pos
            .checked_add(4)
            .ok_or("Raft WAL frame length offset overflowed")?;
        let Some(len_bytes) = bytes.get(pos..length_end) else {
            break;
        };
        let body_len =
            u32::from_be_bytes(len_bytes.try_into().map_err(|_| "Raft WAL length")?) as usize;
        if !(MIN_WAL_FRAME_BODY..=MAX_WAL_BYTES).contains(&body_len) {
            return Err("Invalid Raft WAL frame length".into());
        }
        let body_start = length_end;
        let digest_start = body_start
            .checked_add(body_len)
            .ok_or("Raft WAL frame end overflowed")?;
        let frame_end = digest_start
            .checked_add(32)
            .ok_or("Raft WAL checksum end overflowed")?;
        let Some(body) = bytes.get(body_start..digest_start) else {
            break;
        };
        let Some(digest) = bytes.get(digest_start..frame_end) else {
            break;
        };
        if Sha256::digest(body).as_slice() != digest {
            if frame_end < bytes.len() {
                return Err("Checksum mismatch in a middle Raft WAL frame".into());
            }
            break;
        }
        apply_wal_frame(state, body)?;
        pos = frame_end;
        valid = pos as u64;
    }
    Ok(valid)
}

pub(super) fn load_state(path: &Path) -> Result<LoadedState, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoadedState {
                state: StableState::default(),
                base_digest: None,
                wal_len: 0,
            })
        }
        Err(error) => return Err(format!("Could not open {}: {error}", path.display())),
    };
    let bytes = onetdns_core::fs::read_limited(file, MAX_STATE_BYTES as u64).map_err(|error| {
        if error.kind() == std::io::ErrorKind::FileTooLarge {
            "Raft state file exceeds the size limit".to_string()
        } else {
            format!("Could not read the Raft state file: {error}")
        }
    })?;
    let mut state = decode_state(&bytes)?;
    let base_digest: [u8; 32] = bytes[bytes.len() - 32..]
        .try_into()
        .map_err(|_| "Invalid hash length in the Raft state file")?;
    let wal_len = load_wal(&wal_path(path), &base_digest, &mut state)?;
    Ok(LoadedState {
        state,
        base_digest: Some(base_digest),
        wal_len,
    })
}

fn reset_wal(path: &Path, base_digest: &[u8; 32]) -> Result<(), String> {
    let mut header = Vec::with_capacity(WAL_HEADER_LEN);
    header.extend_from_slice(WAL_MAGIC);
    header.extend_from_slice(base_digest);
    write_state_file_atomic(path, &header)
}

/// Returns the hash of what it wrote; the WAL chain restarts from it.
fn store_state(path: &Path, state: &StableView) -> Result<[u8; 32], String> {
    let bytes = encode_state(state)?;
    let digest: [u8; 32] = bytes[bytes.len() - 32..]
        .try_into()
        .map_err(|_| "Invalid hash length in the Raft state file")?;
    write_state_file_atomic(path, &bytes)?;
    Ok(digest)
}

/// The state file is private: writing it in place could leave a half-written file that keeps the
/// node from starting.
fn write_state_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("Could not create the directory for the Raft state file: {error}")
        })?;
    }
    onetdns_core::fs::atomic_write_private(path, bytes)
        .map_err(|error| format!("Could not save the Raft state file: {error}"))
}

#[cfg(test)]
mod tests;
