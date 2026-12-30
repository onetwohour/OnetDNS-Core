//! Connection IDs the peer issues and retires, stateless reset tokens, and path validation.

use super::error::QuicError;
use super::Connection;
use crate::frame::Frame;

/// A connection ID the peer issued; this side sends to it.
pub(super) struct PeerCid {
    /// The handshake connection ID is 0.
    pub(super) sequence: u64,
    pub(super) cid: Vec<u8>,
    /// A client cannot send a reset token in its transport parameters, so the server's entry for
    /// sequence 0 has none.
    pub(super) reset_token: Option<[u8; 16]>,
}

impl Connection {
    pub fn set_peer_reset_token(&mut self, token: [u8; 16]) {
        self.peer_reset_token = Some(token);
    }

    pub fn reset_received(&self) -> bool {
        self.reset_received
    }

    /// Little is sent on an unvalidated path; otherwise a spoofed migration could point this side's
    /// traffic at someone else.
    pub fn initiate_path_validation(&mut self) -> bool {
        if !self.handshake_complete {
            return false;
        }
        let mut data = [0u8; 8];
        onetdns_tls::sys::fill_random(&mut data);
        self.path_challenge_pending = Some(data);
        self.path_validated = false;
        self.out_frames_app.push(Frame::PathChallenge(data));
        true
    }

    pub fn path_validated(&self) -> bool {
        self.path_validated
    }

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
        sequence: u64,
        retire_prior_to: u64,
        cid: Vec<u8>,
        reset_token: [u8; 16],
    ) -> Result<(), QuicError> {
        if self.remote_cid.is_empty() {
            return Err(QuicError::Frame);
        }
        if let Some(known) = self
            .peer_cids
            .iter()
            .find(|known| known.sequence == sequence || known.cid == cid)
        {
            let repeated = known.sequence == sequence
                && known.cid == cid
                && known.reset_token == Some(reset_token);
            return if repeated {
                Ok(())
            } else {
                Err(QuicError::Frame)
            };
        }
        if sequence < self.peer_retire_prior_to {
            return self.retire_peer_cid(sequence);
        }
        if retire_prior_to > self.peer_retire_prior_to {
            self.peer_retire_prior_to = retire_prior_to;
            let mut retired = Vec::new();
            self.peer_cids.retain(|known| {
                let keep = known.sequence >= retire_prior_to;
                if !keep {
                    retired.push(known.sequence);
                }
                keep
            });
            for retired_sequence in retired {
                self.retire_peer_cid(retired_sequence)?;
            }
        }
        let index = self
            .peer_cids
            .partition_point(|known| known.sequence < sequence);
        self.peer_cids.insert(
            index,
            PeerCid {
                sequence,
                cid,
                reset_token: Some(reset_token),
            },
        );
        if self.peer_cid_in_use < self.peer_retire_prior_to {
            let next = &self.peer_cids[0];
            self.peer_cid_in_use = next.sequence;
            self.remote_cid = next.cid.clone();
            self.peer_reset_token = next.reset_token;
        }
        if self.peer_cids.len() as u64 > self.base_tp.active_connection_id_limit {
            return Err(QuicError::ConnectionIdLimit);
        }
        Ok(())
    }

    /// The sequence is remembered until the packet carrying the retirement is acknowledged, so the
    /// same notice is not queued again. RFC 9000 asks to handle unacknowledged retirements up to
    /// twice this side's limit and allows CONNECTION_ID_LIMIT_ERROR beyond that; without a cap, a
    /// peer that never acknowledges could keep issuing IDs and grow this side's notices without
    /// end.
    fn retire_peer_cid(&mut self, sequence: u64) -> Result<(), QuicError> {
        if self.retiring_peer_cids.contains(&sequence) {
            return Ok(());
        }
        let limit = self.base_tp.active_connection_id_limit.saturating_mul(2);
        if self.retiring_peer_cids.len() as u64 >= limit {
            return Err(QuicError::ConnectionIdLimit);
        }
        self.retiring_peer_cids.push(sequence);
        self.out_frames_app
            .push(Frame::RetireConnectionId(sequence));
        Ok(())
    }

    pub fn local_connection_id(&self) -> &[u8] {
        &self.local_cid
    }

    pub fn remote_connection_id(&self) -> &[u8] {
        &self.remote_cid
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/cid.rs"]
mod tests;
