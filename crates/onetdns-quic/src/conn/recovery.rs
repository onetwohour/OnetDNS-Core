//! Loss recovery and congestion control: acknowledgments, RTT, lost packets, and timers.

use super::error::QuicError;
use super::limits::{MAX_DATAGRAM, MAX_PACKET_PAYLOAD};
use super::{Connection, APP, HANDSHAKE, INITIAL};
use crate::frame::Frame;

/// Packets a PTO may send beyond the congestion window, the two RFC 9002 allows: one lost datagram
/// need not wait for the next PTO, and the overshoot stays bounded.
const PROBE_PACKETS: u8 = 2;

/// Kept until acknowledged or declared lost.
pub(super) struct SentPacket {
    pn: u64,
    time_ms: u64,
    ack_eliciting: bool,

    /// Counted as bytes in flight.
    pub(super) size: u64,

    /// Resent if the packet is lost.
    pub(super) frames: Vec<Frame>,
}

impl Connection {
    pub(super) fn track_sent(
        &mut self,
        space: usize,
        pn: u64,
        ack_eliciting: bool,
        size: u64,
        frames: Vec<Frame>,
    ) {
        if !ack_eliciting {
            return;
        }
        self.bytes_in_flight += size;
        self.last_activity_ms = self.now_ms;
        self.spaces[space].last_ack_eliciting_ms = self.now_ms;
        self.spaces[space].sent.push(SentPacket {
            pn,
            time_ms: self.now_ms,
            ack_eliciting,
            size,
            frames,
        });
    }

    pub(super) fn on_ack(
        &mut self,
        space: usize,
        largest: u64,
        delay: u64,
        first_range: u64,
        ranges: &[(u64, u64)],
    ) -> Result<(), QuicError> {
        if largest >= self.spaces[space].next_pn {
            return Err(QuicError::Frame);
        }
        let acked = ack_ranges(largest, first_range, ranges).ok_or(QuicError::FrameEncoding)?;
        let now = self.now_ms;
        let mut newly_largest_time: Option<u64> = None;
        let mut acked_bytes = 0u64;
        let mut congestion_acked_bytes = 0u64;
        let sent = std::mem::take(&mut self.spaces[space].sent);
        let mut remaining = Vec::with_capacity(sent.len());
        for sp in sent {
            let range = acked
                .get(acked.partition_point(|&(lo, _)| lo > sp.pn))
                .copied();
            if range.is_some_and(|(lo, hi)| (lo..=hi).contains(&sp.pn)) {
                for frame_value in &sp.frames {
                    if let Frame::RetireConnectionId(sequence) = frame_value {
                        self.retiring_peer_cids
                            .retain(|retiring| retiring != sequence);
                    }
                }
                acked_bytes += sp.size;
                if self
                    .recovery_start_ms
                    .is_none_or(|recovery_start| sp.time_ms > recovery_start)
                {
                    congestion_acked_bytes += sp.size;
                }
                if sp.pn == largest && sp.ack_eliciting {
                    newly_largest_time = Some(sp.time_ms);
                }
            } else {
                remaining.push(sp);
            }
        }
        self.spaces[space].sent = remaining;
        let state = &mut self.spaces[space];
        let largest_advanced = state.largest_acked.is_none_or(|prev| largest > prev);
        state.largest_acked = Some(
            state
                .largest_acked
                .map_or(largest, |prev| prev.max(largest)),
        );
        // ACK-only packets are not tracked, so new packets can be acknowledged with no acknowledged
        // bytes; an advanced largest acknowledged number shows it. Skipping loss detection then
        // would leave packets lost before it to the PTO, whose interval doubles each time, even
        // while the peer keeps acknowledging.
        if acked_bytes == 0 && !largest_advanced {
            return Ok(());
        }
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked_bytes);
        if let Some(t) = newly_largest_time {
            let ack_delay_ms = if space == APP {
                self.peer_tp.as_ref().map_or(0, |tp| {
                    delay
                        .checked_shl(tp.ack_delay_exponent as u32)
                        .unwrap_or(u64::MAX)
                        .saturating_add(999)
                        .saturating_div(1000)
                        .min(tp.max_ack_delay)
                })
            } else {
                0
            };
            self.update_rtt(now.saturating_sub(t), ack_delay_ms);
        }
        self.pto_count = 0;
        if congestion_acked_bytes > 0 {
            self.on_cc_ack(congestion_acked_bytes);
        }
        self.detect_lost(space);
        Ok(())
    }

    /// A packet is lost when it is far enough behind the largest acknowledged number, or was sent
    /// before it more than 9/8 RTT ago. For one not yet past the time threshold, that time goes
    /// into loss_time_ms so on_timeout decides then without a new ACK.
    fn detect_lost(&mut self, space: usize) {
        const PACKET_THRESHOLD: u64 = 3;
        let Some(largest_acked) = self.spaces[space].largest_acked else {
            return;
        };
        let now = self.now_ms;
        let loss_delay = (self.srtt_ms.max(self.latest_rtt_ms) * 9 / 8).max(1);
        let sent = std::mem::take(&mut self.spaces[space].sent);
        let mut remaining = Vec::with_capacity(sent.len());
        let mut lost_frames = Vec::new();
        let mut lost_bytes = 0u64;
        let mut newest_lost_time = None;
        let mut loss_time: Option<u64> = None;
        for sp in sent {
            if sp.pn > largest_acked {
                remaining.push(sp);
                continue;
            }
            let lost_by_pn = sp.pn + PACKET_THRESHOLD <= largest_acked;
            let lost_by_time = now.saturating_sub(sp.time_ms) >= loss_delay;
            if lost_by_pn || lost_by_time {
                lost_bytes += sp.size;
                newest_lost_time =
                    Some(newest_lost_time.map_or(sp.time_ms, |t: u64| t.max(sp.time_ms)));
                lost_frames.extend(sp.frames);
            } else {
                let due = sp.time_ms.saturating_add(loss_delay);
                loss_time = Some(loss_time.map_or(due, |t| t.min(due)));
                remaining.push(sp);
            }
        }
        self.spaces[space].sent = remaining;
        self.spaces[space].loss_time_ms = loss_time;
        // Packets without frames still count in flight: PING-only ones, or those whose frames a PTO
        // already moved. Filtering by frames would never subtract their size, and the congestion
        // window would stay shut.
        if lost_bytes == 0 {
            return;
        }
        self.spaces[space].rtx.extend(lost_frames);
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);
        if newest_lost_time.is_some_and(|lost_time| {
            self.recovery_start_ms
                .is_none_or(|recovery_start| lost_time > recovery_start)
        }) {
            self.on_cc_loss();
            self.recovery_start_ms = Some(now);
        }
    }

    /// Needs packets awaiting acknowledgment. The application space arms only after the handshake
    /// is confirmed; before that the peer may lack keys for those packets, or this side for the
    /// acknowledgments.
    fn pto_armed(&self, space: usize) -> bool {
        !self.spaces[space].sent.is_empty() && (space != APP || self.handshake_confirmed)
    }

    fn pto_deadline(&self) -> Option<u64> {
        let period = self.pto_ms();
        [INITIAL, HANDSHAKE, APP]
            .into_iter()
            .filter(|&space| self.pto_armed(space))
            .map(|space| {
                self.spaces[space]
                    .last_ack_eliciting_ms
                    .saturating_add(period)
            })
            .min()
    }

    /// Queues this space's unacknowledged frames, oldest first, as many as the probes carry.
    /// Resending only the oldest packet would rotate through several unacknowledged packets one per
    /// PTO with the interval doubling each time, and data whose copies keep getting lost would
    /// never arrive; moving everything would resend the whole window on one lost tail. Loss
    /// detection handles the rest once a probe is acknowledged. The original packets stay for
    /// acknowledgment and RTT; only their frames move. With nothing to resend, a PING goes out.
    fn queue_probe(&mut self, space: usize) {
        let state = &mut self.spaces[space];
        let mut budget = usize::from(PROBE_PACKETS) * MAX_PACKET_PAYLOAD;
        let mut requeued = false;
        for packet in state
            .sent
            .iter_mut()
            .filter(|packet| !packet.frames.is_empty())
        {
            let size = usize::try_from(packet.size).unwrap_or(usize::MAX);
            if requeued && size > budget {
                break;
            }
            budget = budget.saturating_sub(size);
            state.rtx.extend(std::mem::take(&mut packet.frames));
            requeued = true;
        }
        if state.rtx.is_empty() {
            state.rtx.push(Frame::Ping);
        }
    }

    /// Runs loss detection and the PTO, and closes after the idle deadline. A closed connection
    /// only checks whether its closing or draining period has ended.
    ///
    /// False when closed or when no deadline is pending.
    pub fn on_timeout(&mut self, now_ms: u64) -> bool {
        self.now_ms = now_ms;
        if self.closed {
            if self
                .close_period
                .as_ref()
                .is_some_and(|period| period.is_over(now_ms))
            {
                self.close_period = None;
            }
            return false;
        }
        if self.idle_deadline_ms().is_some_and(|due| now_ms >= due) {
            self.closed = true;
            self.idle_timed_out = true;
            self.discard_send_output();
            return false;
        }

        let mut lost_by_time = false;
        for space in [INITIAL, HANDSHAKE, APP] {
            if self.spaces[space]
                .loss_time_ms
                .is_some_and(|due| due <= now_ms)
            {
                self.detect_lost(space);
                lost_by_time = true;
            }
        }
        if lost_by_time {
            self.flush();
            return true;
        }

        let Some(deadline) = self.pto_deadline() else {
            return false;
        };
        if now_ms < deadline {
            return true;
        }
        // RFC 9002 suggests probing every space awaiting acknowledgment, not just the one whose PTO
        // fired. With Initial and Handshake both pending during the handshake, one space's PTO then
        // cannot double the other's deadline.
        for space in [INITIAL, HANDSHAKE, APP] {
            if self.pto_armed(space) {
                self.queue_probe(space);
            }
        }
        self.pto_count = (self.pto_count + 1).min(8);
        self.flush_packets(PROBE_PACKETS);
        true
    }

    /// When `on_timeout` next has work: a loss timer, the PTO, the idle deadline, or the end of the
    /// closing or draining period. None when nothing is pending.
    pub fn next_timeout_ms(&self) -> Option<u64> {
        if self.closed {
            return self.close_period.as_ref().map(|period| period.until_ms);
        }
        let loss = [INITIAL, HANDSHAKE, APP]
            .into_iter()
            .filter_map(|space| self.spaces[space].loss_time_ms)
            .min();
        [self.idle_deadline_ms(), loss, self.pto_deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    fn idle_deadline_ms(&self) -> Option<u64> {
        let peer_idle = self.peer_tp.as_ref().map_or(0, |tp| tp.max_idle_timeout);
        let idle_timeout = match (self.base_tp.max_idle_timeout, peer_idle) {
            (0, 0) => return None,
            (0, peer) => peer,
            (local, 0) => local,
            (local, peer) => local.min(peer),
        };
        Some(self.last_activity_ms.saturating_add(idle_timeout))
    }

    /// This state machine never reads a clock.
    pub fn set_now(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    pub fn srtt_ms(&self) -> u64 {
        self.srtt_ms
    }

    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    /// Without the exponential backoff.
    pub fn base_pto_ms(&self) -> u64 {
        self.srtt_ms + (4 * self.rttvar_ms).max(1) + 25
    }

    /// Doubles with each consecutive PTO.
    fn pto_ms(&self) -> u64 {
        self.base_pto_ms()
            .saturating_mul(1u64 << self.pto_count.min(6))
    }

    /// The peer's reported ACK delay is subtracted.
    fn update_rtt(&mut self, sample_ms: u64, ack_delay_ms: u64) {
        let sample = sample_ms.max(1);
        self.latest_rtt_ms = sample;
        self.min_rtt_ms = self.min_rtt_ms.min(sample);
        let adjusted = if sample > self.min_rtt_ms.saturating_add(ack_delay_ms) {
            sample - ack_delay_ms
        } else {
            sample
        };
        if !self.have_rtt {
            self.srtt_ms = adjusted;
            self.rttvar_ms = adjusted / 2;
            self.have_rtt = true;
        } else {
            let var_sample = self.srtt_ms.abs_diff(adjusted);
            self.rttvar_ms = (3 * self.rttvar_ms + var_sample) / 4;
            self.srtt_ms = (7 * self.srtt_ms + adjusted) / 8;
        }
    }

    fn on_cc_ack(&mut self, acked: u64) {
        let mss = MAX_DATAGRAM as u64;
        if self.cwnd < self.ssthresh {
            self.cwnd += acked;
        } else {
            self.cwnd += (mss * acked / self.cwnd).max(1);
        }
    }

    fn on_cc_loss(&mut self) {
        let mss = MAX_DATAGRAM as u64;
        self.ssthresh = (self.cwnd / 2).max(2 * mss);
        self.cwnd = self.ssthresh;
    }

    pub(super) fn can_send_new(&self) -> bool {
        self.bytes_in_flight < self.cwnd
    }
}

/// PADDING, ACK and CONNECTION_CLOSE are not, per RFC 9002.
pub(super) fn is_ack_eliciting(f: &Frame) -> bool {
    !matches!(
        f,
        Frame::Padding(_) | Frame::Ack { .. } | Frame::ConnectionClose { .. }
    )
}

/// ACK and PADDING are never resent.
pub(super) fn is_retransmittable(f: &Frame) -> bool {
    matches!(
        f,
        Frame::Crypto { .. }
            | Frame::Stream { .. }
            | Frame::ResetStream { .. }
            | Frame::StopSending { .. }
            | Frame::MaxData(_)
            | Frame::MaxStreamData { .. }
            | Frame::MaxStreams { .. }
            | Frame::HandshakeDone
            | Frame::NewConnectionId { .. }
            | Frame::RetireConnectionId(_)
            | Frame::PathChallenge(_)
    )
}

/// Expands ACK frame ranges into packet number ranges; None when malformed.
pub(super) fn ack_ranges(
    largest: u64,
    first_range: u64,
    ranges: &[(u64, u64)],
) -> Option<Vec<(u64, u64)>> {
    let lo = largest.checked_sub(first_range)?;
    let mut out = Vec::with_capacity(ranges.len().saturating_add(1));
    out.push((lo, largest));
    let mut cur = lo;
    for &(gap, len) in ranges {
        let next_hi = cur.checked_sub(gap.checked_add(2)?)?;
        let next_lo = next_hi.checked_sub(len)?;
        out.push((next_lo, next_hi));
        cur = next_lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests;
