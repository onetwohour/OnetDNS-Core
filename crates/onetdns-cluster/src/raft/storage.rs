//! The node's durable state: a state file, and a WAL of the changes since it. The WAL names the
//! state file it follows by hash, so one left from an older state file is never replayed. A later
//! release adds values after the fixed fields of the state file and of each WAL frame
//! (`skip_later_values`) instead of changing them.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::bytes::{put_bytes, put_entries, put_u64, read_later_values, skip_later_values, Reader};
use super::{follows, LogEntry, NodeId, RaftNode, Snapshot, MAX_SNAPSHOT_BYTES};

/// The last byte versions the fixed fields.
const STATE_MAGIC: &[u8; 12] = b"ONETRAFT\0\0\0\x01";

/// The state file's later value that lists the voters, this node included, in ascending order.
const VOTERS: u64 = 1;

const WAL_MAGIC: &[u8; 12] = b"ONETRAFTWAL1";

const DIGEST_LEN: usize = 32;

/// Magic, then the hash of the state file.
const WAL_HEADER_LEN: usize = WAL_MAGIC.len() + DIGEST_LEN;

/// Term, vote, commit index, applied index and boot counter.
const PROGRESS_LEN: usize = 8 + (1 + 8) + 8 + 8 + 8;

/// A shorter frame body is truncated.
const MIN_WAL_FRAME_BODY: usize = PROGRESS_LEN + 8 + 4;

/// What a state file takes beside its snapshot data and entries.
pub(super) const STATE_OVERHEAD: usize =
    STATE_MAGIC.len() + PROGRESS_LEN + (8 + 8 + 4) + 4 + DIGEST_LEN;

/// Past this the WAL folds into the state file.
const MAX_WAL_BYTES: usize = 4 * 1024 * 1024;

/// The writer refuses more, so a damaged file cannot force a larger allocation.
pub(super) const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;

/// State that must survive a restart.
#[derive(Default)]
pub(super) struct StableState {
    pub(super) current_term: u64,
    pub(super) voted_for: Option<NodeId>,
    pub(super) commit_index: u64,
    pub(super) last_applied: u64,

    /// Grows on every start; the transport's replay window builds on it.
    pub(super) boot_counter: u64,
    pub(super) snapshot: Option<Snapshot>,
    pub(super) log: Vec<LogEntry>,

    /// The voters when the state file was written; a file older than the list has none.
    pub(super) voters: Option<Vec<NodeId>>,
}

pub(super) struct LoadedState {
    pub(super) state: StableState,
    /// Hash of the state file body.
    pub(super) base_digest: Option<[u8; DIGEST_LEN]>,

    /// WAL length that produced this state.
    pub(super) wal_len: u64,
}

impl RaftNode {
    /// Whether the state file still fits with `entry` in the log, the voters' list included.
    pub(super) fn log_has_room(&self, entry: &LogEntry) -> bool {
        let voters = 8 + 4 + 8 * (self.peers.len() + 1);
        self.log.has_room(entry, self.cfg.max_entry_bytes, voters)
    }

    /// On failure also stops the node: one that cannot keep its state must not take part.
    pub(super) fn persist(&mut self) -> Result<(), String> {
        let Some(path) = self.storage_path.clone() else {
            return Ok(());
        };
        self.persist_at(&path).map_err(|error| {
            let error = format!("Could not save Raft state to disk: {error}");
            self.fail_stop(error.clone());
            error
        })
    }

    /// Appends the change to the WAL, or rewrites the whole state file once the WAL is over budget
    /// or the snapshot changed. Rewriting the full log every time would cost in proportion to its
    /// length.
    fn persist_at(&mut self, path: &Path) -> Result<(), String> {
        let frame = match self.base_digest {
            Some(_) if !self.rewrite_state => Some(self.encode_wal_frame()?),
            _ => None,
        };
        let room = (MAX_WAL_BYTES as u64).saturating_sub(self.wal_len);
        match frame.filter(|frame| frame.len() as u64 <= room) {
            Some(frame) => self.append_wal_frame(path, &frame)?,
            None => {
                self.wal_file = None;
                let digest = self.store_state(path)?;
                reset_wal(&wal_path(path), &digest)?;
                self.wal_len = WAL_HEADER_LEN as u64;
                self.base_digest = Some(digest);
                self.rewrite_state = false;
            }
        }
        self.log.set_durable();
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
        self.persist()?;
        Ok(next)
    }

    /// Returns the hash of what it wrote, for the WAL to name.
    fn store_state(&self, path: &Path) -> Result<[u8; DIGEST_LEN], String> {
        let mut bytes = self.encode_state()?;
        let digest: [u8; DIGEST_LEN] = Sha256::digest(&bytes).into();
        bytes.extend_from_slice(&digest);
        if bytes.len() > MAX_STATE_BYTES {
            return Err("Raft state file exceeds the size limit".into());
        }
        write_state_file_atomic(path, &bytes)?;
        Ok(digest)
    }

    /// Refuses what `decode_state` would not read back.
    fn encode_state(&self) -> Result<Vec<u8>, String> {
        let snapshot = self.snapshot.as_ref();
        if !consistent(
            self.commit_index,
            self.last_applied,
            snapshot,
            &self.log,
            self.cfg.max_entry_bytes,
        ) {
            return Err("Raft persistent state has an invalid value range".into());
        }
        let mut out = STATE_MAGIC.to_vec();
        self.put_progress(&mut out);
        put_u64(&mut out, self.snapshot_index());
        put_u64(&mut out, snapshot.map_or(0, |snapshot| snapshot.term));
        put_bytes(&mut out, snapshot.map_or(&[], |snapshot| &snapshot.data));
        put_entries(&mut out, &self.log);
        put_u64(&mut out, VOTERS);
        let voters: Vec<u8> = self
            .voters()
            .iter()
            .flat_map(|id| id.to_be_bytes())
            .collect();
        put_bytes(&mut out, &voters);
        Ok(out)
    }

    /// Only the entries that are not on disk yet go into the frame.
    fn encode_wal_frame(&self) -> Result<Vec<u8>, String> {
        let kept = self.log.durable();
        let entries = &self.log[kept..];
        let first = self.snapshot_index().saturating_add(kept as u64);
        if !follows(first, entries, self.cfg.max_entry_bytes) {
            return Err("Invalid Raft WAL entry index or size".into());
        }
        let mut body = Vec::new();
        self.put_progress(&mut body);
        put_u64(&mut body, kept as u64);
        put_entries(&mut body, entries);
        let mut out = Vec::with_capacity(4 + body.len() + DIGEST_LEN);
        put_bytes(&mut out, &body);
        out.extend_from_slice(&Sha256::digest(&body));
        Ok(out)
    }

    fn put_progress(&self, out: &mut Vec<u8>) {
        put_u64(out, self.current_term);
        out.push(u8::from(self.voted_for.is_some()));
        put_u64(out, self.voted_for.unwrap_or(0));
        put_u64(out, self.commit_index);
        put_u64(out, self.last_applied);
        put_u64(out, self.boot_counter);
    }
}

impl StableState {
    /// Reads what `put_progress` wrote.
    fn read_progress(body: &mut Reader) -> Option<Self> {
        Some(Self {
            current_term: body.u64()?,
            voted_for: {
                let voted = body.flag()?;
                let candidate = body.u64()?;
                voted.then_some(candidate)
            },
            commit_index: body.u64()?,
            last_applied: body.u64()?,
            boot_counter: body.u64()?,
            ..Self::default()
        })
    }

    fn read(body: &mut Reader) -> Option<Self> {
        let progress = Self::read_progress(body)?;
        let (index, term, data) = (body.u64()?, body.u64()?, body.bytes()?);
        let absent = index == 0 && term == 0 && data.is_empty();
        Some(Self {
            snapshot: (!absent).then(|| Snapshot {
                index,
                term,
                data: data.to_vec(),
            }),
            log: body.entries()?,
            ..progress
        })
    }
}

/// Whether a node can go on from these: the log follows the snapshot, what is applied is committed,
/// and what is committed is there.
fn consistent(
    commit_index: u64,
    last_applied: u64,
    snapshot: Option<&Snapshot>,
    log: &[LogEntry],
    max_entry_bytes: usize,
) -> bool {
    let base = snapshot.map_or(0, |snapshot| snapshot.index);
    snapshot.is_none_or(|snapshot| {
        snapshot.index != 0
            && snapshot.term != 0
            && (1..=MAX_SNAPSHOT_BYTES).contains(&snapshot.data.len())
    }) && follows(base, log, max_entry_bytes)
        && base <= last_applied
        && last_applied <= commit_index
        && commit_index <= base.saturating_add(log.len() as u64)
}

/// Treats the file as untrusted: a damaged or edited one cannot force a huge allocation or a
/// panic.
fn decode_state(
    bytes: &[u8],
    max_entry_bytes: usize,
) -> Result<(StableState, [u8; DIGEST_LEN]), String> {
    let (body, digest) = bytes
        .split_last_chunk()
        .ok_or("Invalid Raft state file size")?;
    if Sha256::digest(body).as_slice() != digest {
        return Err("Raft state file checksum mismatch".into());
    }
    let mut body = Reader::new(
        body.strip_prefix(STATE_MAGIC)
            .ok_or("Raft state file identifier or version does not match the current format")?,
    );
    let mut state = StableState::read(&mut body).ok_or("Malformed Raft state file")?;
    read_later_values(body.rest(), "Raft state file", |kind, value| {
        if kind != VOTERS {
            return Ok(false);
        }
        state.voters = Some(read_voters(value).ok_or("Malformed Raft state file")?);
        Ok(true)
    })?;
    if !consistent(
        state.commit_index,
        state.last_applied,
        state.snapshot.as_ref(),
        &state.log,
        max_entry_bytes,
    ) {
        return Err("Malformed Raft state file".into());
    }
    Ok((state, *digest))
}

/// What `RaftNode::voters` gives: at least one, ascending, and none zero.
fn read_voters(bytes: &[u8]) -> Option<Vec<NodeId>> {
    let mut reader = Reader::new(bytes);
    let mut voters = Vec::with_capacity(bytes.len() / 8);
    while !reader.is_empty() {
        voters.push(reader.u64()?);
    }
    (voters.first().is_some_and(|first| *first != 0)
        && voters.is_sorted_by(|before, after| before < after))
    .then_some(voters)
}

fn wal_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("raft.state");
    path.with_file_name(format!("{name}.wal"))
}

/// Called in order while restoring.
fn apply_wal_frame(
    state: &mut StableState,
    body: &[u8],
    max_entry_bytes: usize,
) -> Result<(), String> {
    let mut body = Reader::new(body);
    let (next, kept, entries) = StableState::read_progress(&mut body)
        .and_then(|next| Some((next, body.u64()?, body.entries()?)))
        .ok_or("Malformed Raft WAL frame")?;
    skip_later_values(body.rest(), "Raft WAL frame")?;
    if next.current_term < state.current_term
        || next.commit_index < state.commit_index
        || next.last_applied < state.last_applied
        || next.last_applied > next.commit_index
        || next.boot_counter < state.boot_counter
    {
        return Err("Raft WAL is not monotonic".into());
    }
    if next.current_term == state.current_term
        && state.voted_for.is_some()
        && next.voted_for != state.voted_for
    {
        return Err("Raft WAL changed the vote within the same term".into());
    }
    let base = state.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
    let last_kept = base.saturating_add(kept);
    if kept > state.log.len() as u64 || last_kept < state.commit_index {
        return Err("Invalid Raft WAL truncate range".into());
    }
    if !follows(last_kept, &entries, max_entry_bytes) {
        return Err("Malformed Raft WAL entry".into());
    }
    let mut log = std::mem::take(&mut state.log);
    log.truncate(kept as usize);
    log.extend(entries);
    if next.commit_index > base.saturating_add(log.len() as u64) {
        return Err("Invalid Raft WAL log range".into());
    }
    *state = StableState {
        snapshot: state.snapshot.take(),
        log,
        voters: state.voters.take(),
        ..next
    };
    Ok(())
}

/// Stops at a frame a crash cut short or left unwritten; the caller cuts off what follows the
/// returned length. Damage anywhere else is an error. A WAL of another state file is ignored.
fn load_wal(
    path: &Path,
    base_digest: &[u8; DIGEST_LEN],
    state: &mut StableState,
    max_entry_bytes: usize,
) -> Result<u64, String> {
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
    let (digest, mut frames) = bytes
        .strip_prefix(WAL_MAGIC)
        .and_then(|rest| rest.split_first_chunk::<DIGEST_LEN>())
        .ok_or("Raft WAL header is corrupted")?;
    if digest != base_digest {
        return Ok(0);
    }
    while let Some((length, rest)) = frames.split_first_chunk() {
        if frames.iter().all(|byte| *byte == 0) {
            break;
        }
        let length = u32::from_be_bytes(*length) as usize;
        if !(MIN_WAL_FRAME_BODY..=MAX_WAL_BYTES).contains(&length) {
            return Err("Invalid Raft WAL frame length".into());
        }
        let Some((body, rest)) = rest.split_at_checked(length) else {
            break;
        };
        let Some((digest, rest)) = rest.split_first_chunk::<DIGEST_LEN>() else {
            break;
        };
        if Sha256::digest(body).as_slice() != digest {
            if rest.is_empty() {
                break;
            }
            return Err("Checksum mismatch in a middle Raft WAL frame".into());
        }
        apply_wal_frame(state, body, max_entry_bytes)?;
        frames = rest;
    }
    Ok((bytes.len() - frames.len()) as u64)
}

pub(super) fn load_state(path: &Path, max_entry_bytes: usize) -> Result<LoadedState, String> {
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
    let (mut state, base_digest) = decode_state(&bytes, max_entry_bytes)?;
    let wal_len = load_wal(&wal_path(path), &base_digest, &mut state, max_entry_bytes)?;
    Ok(LoadedState {
        state,
        base_digest: Some(base_digest),
        wal_len,
    })
}

fn reset_wal(path: &Path, base_digest: &[u8; DIGEST_LEN]) -> Result<(), String> {
    write_state_file_atomic(path, &[WAL_MAGIC.as_slice(), base_digest].concat())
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
#[path = "../../tests/unit/raft/storage.rs"]
mod tests;
