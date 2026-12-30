//! The packet number spaces: the keys of each, the packets received and sent in it, and its
//! CRYPTO data.

use super::queue::{FrameQueue, SentPackets};
use super::reassembly::CryptoIn;
use crate::frame::{self, Frame};
use crate::packet::{self, Unsealed};
use crate::protect::PacketKeys;

pub(super) const INITIAL: usize = 0;
pub(super) const HANDSHAKE: usize = 1;
pub(super) const APP: usize = 2;

#[derive(Default)]
pub(super) struct SpaceState {
    pub(super) send_keys: Option<PacketKeys>,
    pub(super) recv_keys: Option<PacketKeys>,
    pub(super) next_pn: u64,
    pub(super) largest_recv: Option<u64>,
    /// Bit i is set once packet largest_recv - i is received. Replays are checked and ACK frames
    /// built against it.
    recv_mask: u128,
    pub(super) ack_pending: bool,
    pub(super) send_crypto_offset: u64,
    pub(super) out_crypto: Vec<u8>,
    pub(super) crypto_in: CryptoIn,

    pub(super) sent: SentPackets,

    pub(super) rtx: FrameQueue,

    /// The reference point for loss detection.
    pub(super) largest_acked: Option<u64>,
    /// The PTO is measured from here, not from the oldest unacknowledged packet: measured from
    /// that, the deadline would already be past right after a probe, and the exponential backoff
    /// would do nothing.
    pub(super) last_ack_eliciting_ms: u64,
    /// When packets not yet lost by the time threshold become lost.
    pub(super) loss_time_ms: Option<u64>,
}

impl SpaceState {
    /// Accepting a duplicate would allow replay. A bitmap covers the recent range, and older
    /// numbers are rejected outright.
    pub(super) fn accept_packet_number(&mut self, pn: u64) -> bool {
        let Some(largest) = self.largest_recv else {
            self.largest_recv = Some(pn);
            self.recv_mask = 1;
            return true;
        };
        if pn > largest {
            let shift = pn - largest;
            self.recv_mask = if shift >= u128::BITS as u64 {
                1
            } else {
                (self.recv_mask << shift) | 1
            };
            self.largest_recv = Some(pn);
            return true;
        }

        let distance = largest - pn;
        if distance >= u128::BITS as u64 {
            return false;
        }
        let bit = 1u128 << distance;
        if self.recv_mask & bit != 0 {
            return false;
        }
        self.recv_mask |= bit;
        true
    }

    /// Acknowledges every packet in the replay window, not only those received since the last ACK,
    /// so losing an ACK does not make the peer count packets lost.
    pub(super) fn ack(&self) -> Option<Frame> {
        let largest = self.largest_recv?;
        let mut mask = self.recv_mask;
        let mut run = mask.trailing_ones();
        let first_range = u64::from(run).checked_sub(1)?;
        let mut ranges = Vec::new();
        loop {
            mask = mask.checked_shr(run).unwrap_or(0);
            if mask == 0 {
                break;
            }
            let gap = mask.trailing_zeros();
            mask >>= gap;
            run = mask.trailing_ones();
            ranges.push((u64::from(gap - 1), u64::from(run - 1)));
        }
        Some(Frame::Ack {
            largest,
            delay: 0,
            first_range,
            ranges,
        })
    }

    /// Writes the ACK the space owes when it fits before `limit`; otherwise it stays owed.
    pub(super) fn append_ack(&mut self, buf: &mut Vec<u8>, limit: usize) {
        if !self.ack_pending {
            return;
        }
        if let Some(ack) = self.ack() {
            if buf.len() + frame::encoded_len(&ack) > limit {
                return;
            }
            frame::encode(buf, &ack);
        }
        self.ack_pending = false;
    }

    /// Takes the `next_pn` that `packet` was begun with, so no key seals twice with one nonce.
    pub(super) fn seal(&mut self, buf: &mut Vec<u8>, packet: &Unsealed) {
        let keys = self.send_keys.as_ref();
        packet::seal(
            keys.expect("Only a space with keys begins a packet"),
            buf,
            packet,
        );
        self.next_pn += 1;
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.out_crypto.capacity()
            + self.crypto_in.retained_payload_bytes()
            + self.sent.retained_bytes()
            + self.rtx.retained_bytes()
    }

    /// Gives back the room of what is empty.
    pub(super) fn rest(&mut self) {
        if self.out_crypto.is_empty() {
            self.out_crypto = Vec::new();
        }
        self.sent.rest();
        self.rtx.rest();
    }
}

/// The handshake uses the first two, so an established connection holds only the third.
pub(super) struct Spaces {
    /// INITIAL and HANDSHAKE, None once discarded. A discarded one is never made again: keys
    /// rebuilt from a late Initial would bring a finished handshake state back.
    long: [Option<Box<SpaceState>>; 2],
    pub(super) app: SpaceState,
}

impl Spaces {
    pub(super) fn new() -> Self {
        Self {
            long: [Some(Box::default()), Some(Box::default())],
            app: SpaceState::default(),
        }
    }

    /// None for one that is discarded.
    pub(super) fn get(&self, space: usize) -> Option<&SpaceState> {
        match space {
            APP => Some(&self.app),
            long => self.long[long].as_deref(),
        }
    }

    pub(super) fn get_mut(&mut self, space: usize) -> Option<&mut SpaceState> {
        match space {
            APP => Some(&mut self.app),
            long => self.long[long].as_deref_mut(),
        }
    }

    /// Those not discarded.
    pub(super) fn iter(&self) -> impl Iterator<Item = &SpaceState> {
        self.long
            .iter()
            .flatten()
            .map(Box::as_ref)
            .chain([&self.app])
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut SpaceState> {
        let long = self.long.iter_mut().flatten().map(Box::as_mut);
        long.chain([&mut self.app])
    }

    /// Takes INITIAL or HANDSHAKE out for good.
    pub(super) fn discard(&mut self, space: usize) -> Option<Box<SpaceState>> {
        self.long[space].take()
    }

    pub(super) fn retained_bytes(&self) -> usize {
        let long = self.long.iter().flatten().count() * size_of::<SpaceState>();
        long + self.iter().map(SpaceState::retained_bytes).sum::<usize>()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/spaces.rs"]
mod tests;
