use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::bytes::{
    put_bytes, put_entries, put_entry_header, put_len, put_u64, skip_later_values, Reader,
};
use super::{follows, LogEntry, NodeId, RaftNode, Snapshot};

/// The last byte versions the fixed fields.
const STATE_MAGIC: &[u8; 12] = b"ONETRAFT\0\0\0\x02";

const WAL_MAGIC: &[u8; 12] = b"ONETRAFTWAL1";

const DIGEST_LEN: usize = 32;

/// Magic, then the hash of the state file.
const WAL_HEADER_LEN: usize = WAL_MAGIC.len() + DIGEST_LEN;

#[derive(Default)]
pub(super) struct StableState {
    pub(super) current_term: u64,
    pub(super) voted_for: Option<NodeId>,
    pub(super) commit_index: u64,
    pub(super) last_applied: u64,

    pub(super) boot_counter: u64,
    pub(super) snapshot: Option<Snapshot>,
    pub(super) log: Vec<LogEntry>,
}

pub(super) struct LoadedState {
    pub(super) state: StableState,
    pub(super) base_digest: Option<[u8; DIGEST_LEN]>,

    pub(super) wal_len: u64,
}

impl RaftNode {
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

    fn persist_at(&mut self, path: &Path) -> Result<(), String> {
        let frame = match self.base_digest {
            Some(_) if !self.rewrite_state => Some(self.encode_wal_frame()?),
            _ => None,
        };
        let room = (self.capacity() as u64).saturating_sub(self.wal_len);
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

    /// A crash before fsync may have left half a frame at the end.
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

    /// The replay window builds on this number, so it never goes back.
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

    fn store_state(&self, path: &Path) -> Result<[u8; DIGEST_LEN], String> {
        if !consistent(
            self.commit_index,
            self.last_applied,
            self.snapshot.as_ref(),
            &self.log,
        ) {
            return Err("Raft persistent state has an invalid value range".into());
        }
        write_atomic(path, |file| {
            let mut out = Digested {
                file: BufWriter::new(file),
                hash: Sha256::new(),
            };
            self.write_state(&mut out)?;
            let digest: [u8; DIGEST_LEN] = out.hash.finalize().into();
            out.file.write_all(&digest)?;
            out.file.flush()?;
            Ok(digest)
        })
    }

    fn write_state(&self, out: &mut impl Write) -> io::Result<()> {
        let snapshot = self.snapshot.as_ref();
        let data = snapshot.map_or(&[][..], |snapshot| &snapshot.data);
        let mut fields = STATE_MAGIC.to_vec();
        self.put_progress(&mut fields);
        put_u64(&mut fields, self.snapshot_index());
        put_u64(&mut fields, snapshot.map_or(0, |snapshot| snapshot.term));
        put_len(&mut fields, data.len());
        out.write_all(&fields)?;
        out.write_all(data)?;
        fields.clear();
        put_len(&mut fields, self.log.len());
        for entry in &*self.log {
            put_entry_header(&mut fields, entry);
            out.write_all(&fields)?;
            out.write_all(&entry.data)?;
            fields.clear();
        }
        out.write_all(&fields)
    }

    fn encode_wal_frame(&self) -> Result<Vec<u8>, String> {
        let kept = self.log.durable();
        let entries = &self.log[kept..];
        let first = self.snapshot_index().saturating_add(kept as u64);
        if !follows(first, entries) {
            return Err("Invalid Raft WAL entry index".into());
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
        Some(Self {
            snapshot: match (index, term, data) {
                (0, 0, []) => None,
                _ => Some(Snapshot::read(index, term, data.to_vec())?),
            },
            log: body.entries()?,
            ..progress
        })
    }
}

fn consistent(
    commit_index: u64,
    last_applied: u64,
    snapshot: Option<&Snapshot>,
    log: &[LogEntry],
) -> bool {
    let base = snapshot.map_or(0, |snapshot| snapshot.index);
    snapshot.is_none_or(|snapshot| snapshot.index != 0 && snapshot.term != 0)
        && follows(base, log)
        && base <= last_applied
        && last_applied <= commit_index
        && commit_index <= base.saturating_add(log.len() as u64)
}

fn decode_state(bytes: &[u8]) -> Result<(StableState, [u8; DIGEST_LEN]), String> {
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
    let state = StableState::read(&mut body).ok_or("Malformed Raft state file")?;
    skip_later_values(body.rest(), "Raft state file")?;
    if !consistent(
        state.commit_index,
        state.last_applied,
        state.snapshot.as_ref(),
        &state.log,
    ) {
        return Err("Malformed Raft state file".into());
    }
    Ok((state, *digest))
}

fn wal_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("raft.state");
    path.with_file_name(format!("{name}.wal"))
}

fn apply_wal_frame(state: &mut StableState, body: &[u8]) -> Result<(), String> {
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
    if !follows(last_kept, &entries) {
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
        ..next
    };
    Ok(())
}

fn load_wal(
    path: &Path,
    base_digest: &[u8; DIGEST_LEN],
    state: &mut StableState,
) -> Result<u64, String> {
    let bytes = match onetdns_core::fs::read_regular(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("Could not read {}: {error}", path.display())),
    };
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
        apply_wal_frame(state, body)?;
        frames = rest;
    }
    Ok((bytes.len() - frames.len()) as u64)
}

pub(super) fn load_state(path: &Path) -> Result<LoadedState, String> {
    let bytes = match onetdns_core::fs::read_regular(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(LoadedState {
                state: StableState::default(),
                base_digest: None,
                wal_len: 0,
            })
        }
        Err(error) => return Err(format!("Could not read {}: {error}", path.display())),
    };
    let (mut state, base_digest) = decode_state(&bytes)?;
    let wal_len = load_wal(&wal_path(path), &base_digest, &mut state)?;
    Ok(LoadedState {
        state,
        base_digest: Some(base_digest),
        wal_len,
    })
}

fn reset_wal(path: &Path, base_digest: &[u8; DIGEST_LEN]) -> Result<(), String> {
    let header = [WAL_MAGIC.as_slice(), base_digest].concat();
    write_atomic(path, |file| file.write_all(&header))
}

fn write_atomic<T>(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<T>,
) -> Result<T, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("Could not create the directory for the Raft state file: {error}")
        })?;
    }
    onetdns_core::fs::atomic_write_with(path, true, write)
        .map_err(|error| format!("Could not save the Raft state file: {error}"))
}

struct Digested<W> {
    file: W,
    hash: Sha256,
}

impl<W: Write> Write for Digested<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.file.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/raft/storage.rs"]
mod tests;
