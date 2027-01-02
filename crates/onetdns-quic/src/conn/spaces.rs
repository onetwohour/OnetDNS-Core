use super::queue::{FrameQueue, SentPackets};
use super::reassembly::CryptoIn;
use crate::frame::{self, Frame};
use crate::packet::{self, Unsealed};
use crate::params::DEFAULT_ACK_DELAY_EXPONENT;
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
    largest_recv_ms: u64,
    /// Bit i is set once packet `largest_recv - i` is received.
    recv_mask: u128,
    ack_pending: bool,
    ack_by_ms: u64,
    pub(super) send_crypto_offset: u64,
    pub(super) out_crypto: Vec<u8>,
    pub(super) crypto_in: CryptoIn,

    pub(super) sent: SentPackets,

    pub(super) rtx: FrameQueue,

    pub(super) largest_acked: Option<u64>,
    /// From the oldest packet, the deadline would be past right after a probe.
    pub(super) last_ack_eliciting_ms: u64,
    pub(super) loss_time_ms: Option<u64>,
}

impl SpaceState {
    /// Numbers older than the bitmap are rejected, or they could be replayed.
    pub(super) fn accept_packet_number(&mut self, pn: u64, now_ms: u64) -> bool {
        let Some(largest) = self.largest_recv else {
            self.largest_recv = Some(pn);
            self.largest_recv_ms = now_ms;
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
            self.largest_recv_ms = now_ms;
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

    /// RFC 9000: at once for a second packet, and for one out of order, which shows a loss.
    pub(super) fn owe_ack(&mut self, pn: u64, now_ms: u64, delay_ms: u64) {
        let follows = pn == 0 || self.recv_mask & 0b10 != 0;
        let waits = self.largest_recv == Some(pn) && follows && !self.ack_pending;
        self.ack_by_ms = now_ms + if waits { delay_ms } else { 0 };
        self.ack_pending = true;
    }

    pub(super) fn ack_by_ms(&self) -> Option<u64> {
        self.ack_pending.then_some(self.ack_by_ms)
    }

    pub(super) fn owes_ack(&self, now_ms: u64) -> bool {
        self.ack_pending && self.ack_by_ms <= now_ms
    }

    pub(super) fn hurry_ack(&mut self) {
        self.ack_by_ms = 0;
    }

    pub(super) fn repeat_ack(&mut self, since_ms: u64) {
        self.ack_pending |= self.largest_recv.is_some() && self.largest_recv_ms >= since_ms;
    }

    /// Never more than it was, or the peer would take its round trip for shorter than it is.
    pub(super) fn ack_delay(&self, now_ms: u64) -> u64 {
        let waited = now_ms.saturating_sub(self.largest_recv_ms + 1);
        waited * (1000 >> DEFAULT_ACK_DELAY_EXPONENT)
    }

    /// Every packet in the window, so a lost ACK does not make packets look lost.
    pub(super) fn ack(&self, delay: u64) -> Option<Frame> {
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
            delay,
            first_range,
            ranges,
        })
    }

    pub(super) fn append_ack(&mut self, buf: &mut Vec<u8>, now_ms: u64, limit: usize) {
        if !self.ack_pending {
            return;
        }
        if let Some(ack) = self.ack(self.ack_delay(now_ms)) {
            if buf.len() + frame::encoded_len(&ack) > limit {
                return;
            }
            frame::encode(buf, &ack);
        }
        self.ack_pending = false;
    }

    /// Takes the number `packet` was begun with, so no key seals twice with one nonce.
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

    pub(super) fn rest(&mut self) {
        if self.out_crypto.is_empty() {
            self.out_crypto = Vec::new();
        }
        self.sent.rest();
        self.rtx.rest();
    }
}

pub(super) struct Spaces {
    /// Never made again: a late Initial would bring a finished handshake back.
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
