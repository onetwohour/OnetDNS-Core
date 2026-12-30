//! The connection IDs the peer issues and retires.

use super::error::QuicError;
use super::Connection;
use crate::cid::Cid;
use crate::frame::Frame;

/// The most a peer may have this side keep, the fewest RFC 9000 lets a side ask for: this side
/// sends to one, and needs the other only when the peer retires that one.
pub(super) const PEER_CID_LIMIT: u64 = 2;

/// A connection ID the peer issued; this side sends to it.
#[derive(Clone, Copy, Default)]
pub(super) struct PeerCid {
    /// The handshake connection ID is 0.
    pub(super) sequence: u64,
    pub(super) cid: Cid,
    /// A client cannot send a reset token in its transport parameters, so the server's entry for
    /// sequence 0 has none.
    pub(super) reset_token: Option<[u8; 16]>,
}

/// The connection IDs the peer issued, [`PEER_CID_LIMIT`] at most.
#[derive(Default)]
pub(super) struct PeerCids {
    /// RFC 9000 forbids recognizing a reset by a retired ID's token, so only this one's counts.
    pub(super) in_use: PeerCid,
    pub(super) spare: Option<PeerCid>,
    /// Every sequence below it is retired.
    retire_prior_to: u64,
    /// Retired, but the packet that said so is not acknowledged yet.
    pub(super) retiring: Vec<u64>,
}

impl PeerCids {
    fn iter(&self) -> impl Iterator<Item = &PeerCid> {
        std::iter::once(&self.in_use).chain(&self.spare)
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.retiring.capacity() * size_of::<u64>()
    }
}

impl Connection {
    /// Follows RFC 9000: a larger retire_prior_to retires earlier IDs before the new one is added,
    /// and if the ID in use was retired, the smallest remaining sequence takes over. An ID arriving
    /// late with an already retired sequence is not added, only retired. The same frame again, as a
    /// retransmission, is not an error.
    ///
    /// Frame when this side sends with a zero-length ID, or when the same sequence or ID comes with
    /// different content. ConnectionIdLimit when live IDs exceed the advertised limit or too many
    /// retirements are pending.
    pub(super) fn on_new_connection_id(
        &mut self,
        issued: PeerCid,
        retire_prior_to: u64,
    ) -> Result<(), QuicError> {
        let cids = &mut self.peer_cids;
        if cids.in_use.cid.is_empty() {
            return Err(QuicError::Frame);
        }
        let known = cids
            .iter()
            .find(|known| known.sequence == issued.sequence || known.cid == issued.cid);
        if let Some(known) = known {
            let repeated = known.sequence == issued.sequence
                && known.cid == issued.cid
                && known.reset_token == issued.reset_token;
            return if repeated {
                Ok(())
            } else {
                Err(QuicError::Frame)
            };
        }
        if issued.sequence < cids.retire_prior_to {
            return self.retire_peer_cid(issued.sequence);
        }
        cids.retire_prior_to = cids.retire_prior_to.max(retire_prior_to);
        let retired = |known: &PeerCid| known.sequence < retire_prior_to;
        let spare = cids.spare;
        let kept = spare.filter(|spare| !retired(spare));
        if !retired(&cids.in_use) {
            if kept.is_some() {
                return Err(QuicError::ConnectionIdLimit);
            }
            cids.spare = Some(issued);
        } else {
            let old = cids.in_use.sequence;
            (cids.in_use, cids.spare) = match kept {
                Some(kept) if kept.sequence < issued.sequence => (kept, Some(issued)),
                kept => (issued, kept),
            };
            self.retire_peer_cid(old)?;
        }
        match spare.filter(retired) {
            Some(spare) => self.retire_peer_cid(spare.sequence),
            None => Ok(()),
        }
    }

    /// The sequence is remembered until the packet carrying the retirement is acknowledged, so the
    /// same notice is not queued again. RFC 9000 asks to handle unacknowledged retirements up to
    /// twice this side's limit and allows CONNECTION_ID_LIMIT_ERROR beyond that; without a cap, a
    /// peer that never acknowledges could keep issuing IDs and grow this side's notices without
    /// end.
    fn retire_peer_cid(&mut self, sequence: u64) -> Result<(), QuicError> {
        let retiring = &mut self.peer_cids.retiring;
        if retiring.contains(&sequence) {
            return Ok(());
        }
        if retiring.len() as u64 >= 2 * PEER_CID_LIMIT {
            return Err(QuicError::ConnectionIdLimit);
        }
        retiring.push(sequence);
        self.out_frames_app
            .push(Frame::RetireConnectionId(sequence));
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/cid.rs"]
mod tests;
