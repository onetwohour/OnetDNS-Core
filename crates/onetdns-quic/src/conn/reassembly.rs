//! Reassembly of CRYPTO and STREAM data that arrives out of order.

use super::error::QuicError;
use super::limits::MAX_PENDING_FRAGMENTS;

#[derive(Default)]
/// Reassembles data that arrives out of order: the contiguous prefix comes out, the rest waits.
pub(super) struct Reasm {
    /// Contiguous up to here.
    pub(super) recv_offset: u64,
    pending: Vec<(u64, Vec<u8>)>,
    pending_bytes: usize,
}

impl Reasm {
    /// Includes the spare capacity of the list and of each piece.
    pub(super) fn retained_payload_bytes(&self) -> usize {
        self.pending
            .capacity()
            .saturating_mul(std::mem::size_of::<(u64, Vec<u8>)>())
            .saturating_add(self.pending.iter().fold(0usize, |total, (_, fragment)| {
                total.saturating_add(fragment.capacity())
            }))
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Takes a piece and returns what became contiguous. The buffered amount is capped; otherwise
    /// one byte at a large offset could hold memory.
    pub(super) fn push(
        &mut self,
        offset: u64,
        data: Vec<u8>,
        max_offset: u64,
    ) -> Result<Vec<u8>, QuicError> {
        let end = offset
            .checked_add(u64::try_from(data.len()).map_err(|_| QuicError::FlowControl)?)
            .ok_or(QuicError::FlowControl)?;
        let max_bytes = usize::try_from(max_offset).map_err(|_| QuicError::FlowControl)?;
        if end > max_offset || data.len() > max_bytes {
            return Err(QuicError::FlowControl);
        }
        if end <= self.recv_offset {
            return Ok(Vec::new());
        }

        let start = offset.max(self.recv_offset);
        let trim = usize::try_from(start - offset).map_err(|_| QuicError::FlowControl)?;
        let data = if trim == 0 {
            data
        } else {
            data[trim..].to_vec()
        };

        let mut overlap_bytes = 0usize;
        let mut touches_existing = false;
        for (existing_offset, existing) in &self.pending {
            let existing_end = existing_offset
                .checked_add(existing.len() as u64)
                .ok_or(QuicError::FlowControl)?;
            if existing_end < start || *existing_offset > end {
                continue;
            }
            touches_existing = true;
            let overlap_start = start.max(*existing_offset);
            let overlap_end = end.min(existing_end);
            if overlap_start < overlap_end {
                let incoming_start =
                    usize::try_from(overlap_start - start).map_err(|_| QuicError::FlowControl)?;
                let existing_start = usize::try_from(overlap_start - *existing_offset)
                    .map_err(|_| QuicError::FlowControl)?;
                let overlap_len = usize::try_from(overlap_end - overlap_start)
                    .map_err(|_| QuicError::FlowControl)?;
                if data[incoming_start..incoming_start + overlap_len]
                    != existing[existing_start..existing_start + overlap_len]
                {
                    return Err(QuicError::Frame);
                }
                overlap_bytes = overlap_bytes.saturating_add(overlap_len);
            }
        }

        let additional = data.len().saturating_sub(overlap_bytes);
        if self.pending_bytes.saturating_add(additional) > max_bytes
            || (self.pending.len() >= MAX_PENDING_FRAGMENTS && !touches_existing)
        {
            return Err(QuicError::FlowControl);
        }

        let mut fragments = std::mem::take(&mut self.pending);
        fragments.push((start, data));
        fragments.sort_unstable_by_key(|(fragment_offset, _)| *fragment_offset);
        let mut merged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(fragments.len());
        for (fragment_offset, fragment) in fragments {
            let Some((last_offset, last)) = merged.last_mut() else {
                merged.push((fragment_offset, fragment));
                continue;
            };
            let last_end = last_offset
                .checked_add(last.len() as u64)
                .ok_or(QuicError::FlowControl)?;
            if fragment_offset > last_end {
                merged.push((fragment_offset, fragment));
                continue;
            }
            let covered =
                usize::try_from(last_end - fragment_offset).map_err(|_| QuicError::FlowControl)?;
            if covered < fragment.len() {
                last.extend_from_slice(&fragment[covered..]);
            }
        }

        let mut out = Vec::new();
        let mut remaining = Vec::with_capacity(merged.len());
        let mut fragments = merged.into_iter();
        while let Some((fragment_offset, fragment)) = fragments.next() {
            if fragment_offset > self.recv_offset {
                remaining.push((fragment_offset, fragment));
                remaining.extend(fragments);
                break;
            }
            let fragment_end = fragment_offset
                .checked_add(fragment.len() as u64)
                .ok_or(QuicError::FlowControl)?;
            if fragment_end <= self.recv_offset {
                continue;
            }
            let start = usize::try_from(self.recv_offset - fragment_offset)
                .map_err(|_| QuicError::FlowControl)?;
            out.extend_from_slice(&fragment[start..]);
            self.recv_offset = fragment_end;
        }
        self.pending_bytes = remaining.iter().fold(0usize, |total, (_, fragment)| {
            total.saturating_add(fragment.len())
        });
        self.pending = remaining;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembly_deduplicates_retransmitted_future_fragment() {
        let mut reasm = Reasm::default();
        for _ in 0..(MAX_PENDING_FRAGMENTS * 4) {
            assert!(reasm
                .push(100, b"future".to_vec(), 1024)
                .unwrap()
                .is_empty());
        }
        assert_eq!(reasm.pending.len(), 1);
        assert_eq!(reasm.pending_bytes, 6);
    }

    #[test]
    fn reassembly_merges_consistent_overlaps_and_delivers_once() {
        let mut reasm = Reasm::default();
        assert!(reasm.push(3, b"def".to_vec(), 1024).unwrap().is_empty());
        assert_eq!(reasm.push(0, b"abcdef".to_vec(), 1024).unwrap(), b"abcdef");
        assert!(reasm.pending.is_empty());
        assert_eq!(reasm.pending_bytes, 0);
        assert_eq!(reasm.recv_offset, 6);
    }

    #[test]
    fn reassembly_rejects_conflicting_overlap_without_corrupting_state() {
        let mut reasm = Reasm::default();
        assert!(reasm.push(3, b"def".to_vec(), 1024).unwrap().is_empty());
        assert_eq!(reasm.push(4, b"XX".to_vec(), 1024), Err(QuicError::Frame));
        assert_eq!(reasm.push(0, b"abc".to_vec(), 1024).unwrap(), b"abcdef");
        assert!(reasm.pending.is_empty());
    }
}
