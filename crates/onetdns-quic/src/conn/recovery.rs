//! Loss recovery and congestion control: acknowledgments, RTT, lost packets, and timers.

use super::close::{ClosePeriod, Closed};
use super::error::QuicError;
use super::limits::MAX_DATAGRAM;
use super::queue::{OutFrame, SentPackets};
use super::spaces::{APP, HANDSHAKE, INITIAL};
use super::Connection;
use crate::frame::Frame;

/// Packets a PTO may send beyond the congestion window, the two RFC 9002 allows: one lost datagram
/// need not wait for the next PTO, and the overshoot stays bounded.
const PROBE_PACKETS: u8 = 2;

/// RFC 9002's initial window for 1200-byte datagrams. Also the most this side sends back to back:
/// RFC 9002 has a sender pace or limit its bursts, and this limit is the one it recommends.
pub(super) const INITIAL_WINDOW: u64 = 10 * MAX_DATAGRAM as u64;

/// RFC 9002's floor for the window.
const MINIMUM_WINDOW: u64 = 2 * MAX_DATAGRAM as u64;

/// RFC 9002: losing every packet sent over this many PTOs means the path is congested, and the
/// window falls to its floor.
const PERSISTENT_CONGESTION_PTOS: u64 = 3;

impl Connection {
    /// Lists the packet with the frames kept while it was built. A frame kept to resend makes its
    /// packet ack-eliciting, so a packet that is not has none.
    pub(super) fn track_sent(&mut self, space: usize, pn: u64, ack_eliciting: bool, size: u64) {
        let Some(state) = self.spaces.get_mut(space) else {
            return;
        };
        if !ack_eliciting {
            debug_assert!(state.sent.building().next().is_none());
            return;
        }
        state.last_ack_eliciting_ms = self.now_ms;
        state.sent.push(pn, self.now_ms, size);
        self.bytes_in_flight += size;
        // Credit runs out only with bytes in flight, like a full window, and `leave_flight` returns
        // it wherever the window reopens.
        self.burst_credit = self.burst_credit.saturating_sub(size);
        if !std::mem::replace(&mut self.sent_since_receive, true) {
            self.last_activity_ms = self.now_ms;
        }
    }

    /// Bytes no longer in the network, acknowledged, lost or abandoned, may go out again at once.
    pub(super) fn leave_flight(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        self.burst_credit = (self.burst_credit + bytes).min(INITIAL_WINDOW);
    }

    pub(super) fn on_ack(
        &mut self,
        space: usize,
        largest: u64,
        delay: u64,
        first_range: u64,
        ranges: &[(u64, u64)],
    ) -> Result<(), QuicError> {
        let Some(state) = self.spaces.get_mut(space) else {
            return Ok(());
        };
        if largest >= state.next_pn {
            return Err(QuicError::Frame);
        }
        let acked = ack_ranges(largest, first_range, ranges).ok_or(QuicError::FrameEncoding)?;
        let now = self.now_ms;
        let recovery_start = self.recovery_start_ms;
        let retiring = &mut self.peer_cids.retiring;
        let streams = &mut self.send_streams;
        let mut newly_largest_time: Option<u64> = None;
        let mut acked_bytes = 0u64;
        let mut congestion_acked_bytes = 0u64;
        for (low, high) in acked {
            state.sent.remove_range(low, high, |packet, frames| {
                for frame_value in frames {
                    match frame_value {
                        OutFrame::Stream(range) => streams.acked(&range),
                        OutFrame::Frame(Frame::RetireConnectionId(sequence)) => {
                            retiring.retain(|&retiring| retiring != sequence);
                        }
                        OutFrame::Frame(_) => {}
                    }
                }
                acked_bytes += packet.size;
                if recovery_start.is_none_or(|start| packet.time_ms > start) {
                    congestion_acked_bytes += packet.size;
                }
                if packet.pn == largest {
                    newly_largest_time = Some(packet.time_ms);
                }
            });
        }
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
        let prior_in_flight = self.bytes_in_flight;
        // A packet that spends the last of the credit may also carry the last of the data.
        let burst_limited = self.burst_credit == 0 && self.has_unsent();
        self.leave_flight(acked_bytes);
        if let Some(t) = newly_largest_time {
            let ack_delay_ms = if space == APP {
                let delay_us = delay.saturating_mul(1 << self.peer_ack_delay_exponent);
                (delay_us / 1000).min(self.peer_max_ack_delay_ms)
            } else {
                0
            };
            self.update_rtt(now.saturating_sub(t), ack_delay_ms);
        }
        self.pto_count = 0;
        if congestion_acked_bytes > 0 {
            self.on_cc_ack(congestion_acked_bytes, prior_in_flight, burst_limited);
        }
        self.detect_lost(space);
        Ok(())
    }

    /// A packet is lost when it is far enough behind the largest acknowledged number, or was sent
    /// before it more than 9/8 RTT ago. For one not yet past the time threshold, that time goes
    /// into loss_time_ms so on_timeout decides then without a new ACK.
    fn detect_lost(&mut self, space: usize) {
        const PACKET_THRESHOLD: u64 = 3;
        let persistent_span = self
            .base_pto_ms()
            .saturating_mul(PERSISTENT_CONGESTION_PTOS);
        let Some(state) = self.spaces.get_mut(space) else {
            return;
        };
        let Some(largest_acked) = state.largest_acked else {
            return;
        };
        let now = self.now_ms;
        let loss_delay = (self.srtt_ms.max(self.latest_rtt_ms) * 9 / 8).max(1);
        let first_sample = self.first_rtt_sample_ms;
        let rtx = &mut state.rtx;
        let mut lost_bytes = 0u64;
        let mut newest_lost_time: Option<u64> = None;
        // The last lost packet number of the current run and when the run's first packet went
        // out. A number missing between two lost packets ends the run: it was acknowledged, or it
        // is a packet this side does not track, which may have been.
        let mut run: Option<(u64, u64)> = None;
        let mut persistent = false;
        state.sent.remove_lost(
            largest_acked,
            |packet| {
                packet.pn + PACKET_THRESHOLD <= largest_acked
                    || now.saturating_sub(packet.time_ms) >= loss_delay
            },
            |packet, frames| {
                lost_bytes += packet.size;
                newest_lost_time =
                    Some(newest_lost_time.map_or(packet.time_ms, |t| t.max(packet.time_ms)));
                // Only packets sent after an RTT sample count, as RFC 9002 has it.
                if first_sample.is_some_and(|sample| packet.time_ms > sample) {
                    let start = match run {
                        Some((pn, start)) if pn + 1 == packet.pn => start,
                        _ => packet.time_ms,
                    };
                    persistent |= packet.time_ms.saturating_sub(start) > persistent_span;
                    run = Some((packet.pn, start));
                } else {
                    run = None;
                }
                rtx.extend(frames);
            },
        );
        state.loss_time_ms = state
            .sent
            .up_to(largest_acked)
            .map(|packet| packet.time_ms.saturating_add(loss_delay))
            .min();
        // Packets without frames still count in flight: PING-only ones, or those whose frames a PTO
        // already moved. Filtering by frames would never subtract their size, and the congestion
        // window would stay shut.
        if lost_bytes == 0 {
            return;
        }
        self.leave_flight(lost_bytes);
        if newest_lost_time.is_some_and(|lost_time| {
            self.recovery_start_ms
                .is_none_or(|recovery_start| lost_time > recovery_start)
        }) {
            self.on_cc_loss();
            self.recovery_start_ms = Some(now);
        }
        if persistent {
            self.cwnd = MINIMUM_WINDOW;
            self.recovery_start_ms = None;
        }
    }

    /// Needs packets awaiting acknowledgment. The application space arms only after the handshake
    /// is confirmed; before that the peer may lack keys for those packets, or this side for the
    /// acknowledgments.
    fn pto_armed(&self, space: usize) -> bool {
        let state = self.spaces.get(space);
        (space != APP || self.handshake_confirmed)
            && state.is_some_and(|state| !state.sent.is_empty())
    }

    fn pto_deadline(&self) -> Option<u64> {
        let backoff = 1u64.checked_shl(self.pto_count).unwrap_or(u64::MAX);
        [INITIAL, HANDSHAKE, APP]
            .into_iter()
            .filter(|&space| self.pto_armed(space))
            .filter_map(|space| {
                let sent = self.spaces.get(space)?.last_ack_eliciting_ms;
                Some(sent.saturating_add(self.space_pto_ms(space).saturating_mul(backoff)))
            })
            .min()
    }

    /// Queues this space's unacknowledged frames, oldest first, as many as the probes carry.
    /// Resending only the oldest packet would rotate through several unacknowledged packets one per
    /// PTO with the interval doubling each time, and data whose copies keep getting lost would
    /// never arrive; moving everything would resend the whole window on one lost tail. Loss
    /// detection handles the rest once a probe is acknowledged. The original packets stay for
    /// acknowledgment and RTT; only their frames move, less the stream data of streams stopped
    /// since. With nothing to resend, a PING goes out.
    fn queue_probe(&mut self, space: usize) {
        let streams = &self.send_streams;
        let Some(state) = self.spaces.get_mut(space) else {
            return;
        };
        let mut budget = usize::from(PROBE_PACKETS) * MAX_DATAGRAM;
        let mut requeued = false;
        state.sent.requeue_oldest(
            &mut state.rtx,
            |size| {
                let size = usize::try_from(size).unwrap_or(usize::MAX);
                if requeued && size > budget {
                    return false;
                }
                budget = budget.saturating_sub(size);
                requeued = true;
                true
            },
            |frame| match frame {
                OutFrame::Stream(range) => streams.resend(range).is_some(),
                OutFrame::Frame(_) => true,
            },
        );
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
        if let Some(closed) = &mut self.closed {
            closed.on_timeout(now_ms);
            return false;
        }
        if self.idle_deadline_ms().is_some_and(|due| now_ms >= due) {
            self.closed = Some(Box::new(Closed::idle()));
            self.discard_unsent_frames();
            return false;
        }

        let mut lost_by_time = false;
        for space in [INITIAL, HANDSHAKE, APP] {
            let due = self.spaces.get(space).and_then(|state| state.loss_time_ms);
            if due.is_some_and(|due| due <= now_ms) {
                self.detect_lost(space);
                lost_by_time = true;
            }
        }
        if lost_by_time {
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
        // The idle timeout, which probes do not restart, ends probing a peer that is gone.
        self.pto_count = self.pto_count.saturating_add(1);
        self.probes = PROBE_PACKETS;
        true
    }

    /// When `on_timeout` next has work: a loss timer, the PTO, the idle deadline, or the end of the
    /// closing or draining period. None when nothing is pending.
    pub fn next_timeout_ms(&self) -> Option<u64> {
        if let Some(closed) = &self.closed {
            return closed.period().map(ClosePeriod::until_ms);
        }
        let loss = self
            .spaces
            .iter()
            .filter_map(|state| state.loss_time_ms)
            .min();
        [self.idle_deadline_ms(), loss, self.pto_deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    fn idle_deadline_ms(&self) -> Option<u64> {
        if self.idle_timeout_ms == 0 {
            return None;
        }
        // A shorter timeout would close a connection that is still probing a lost packet.
        let idle_timeout = self
            .idle_timeout_ms
            .max(self.base_pto_ms().saturating_mul(3));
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

    /// What the packets that carry `len` bytes of a stream's data keep until acknowledged at the
    /// least, as [`Connection::retained_payload_bytes`] counts them: one packet for each datagram's
    /// worth of the data, carrying nothing else.
    pub const fn sent_packets_bytes(len: usize) -> usize {
        len.div_ceil(MAX_DATAGRAM) * SentPackets::ONE_RANGE_BYTES
    }

    /// Whether everything queued went out and the peer acknowledged every packet it must, so
    /// closing now loses nothing the peer is owed. Only ack-eliciting packets are kept as sent.
    pub fn is_delivered(&self) -> bool {
        !self.send_streams.has_unsent()
            && self.out_frames_app.is_empty()
            && self.out_limits.is_empty()
            && self.spaces.iter().all(|space| {
                space.sent.is_empty() && space.rtx.is_empty() && space.out_crypto.is_empty()
            })
    }

    /// When the idle timer last restarted: the last packet received, or the first ack-eliciting
    /// packet sent after it.
    pub fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms
    }

    /// The Application Data PTO without the exponential backoff.
    pub fn base_pto_ms(&self) -> u64 {
        self.space_pto_ms(APP)
    }

    /// The peer may hold an acknowledgment of Application Data for its `max_ack_delay`, and
    /// acknowledges Initial and Handshake packets at once.
    fn space_pto_ms(&self, space: usize) -> u64 {
        let pto = self.srtt_ms + (4 * self.rttvar_ms).max(1);
        if space == APP {
            pto + self.peer_max_ack_delay_ms
        } else {
            pto
        }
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
        if self.first_rtt_sample_ms.is_none() {
            self.srtt_ms = adjusted;
            self.rttvar_ms = adjusted / 2;
            self.first_rtt_sample_ms = Some(self.now_ms);
        } else {
            let var_sample = self.srtt_ms.abs_diff(adjusted);
            self.rttvar_ms = (3 * self.rttvar_ms + var_sample) / 4;
            self.srtt_ms = (7 * self.srtt_ms + adjusted) / 8;
        }
    }

    /// RFC 9002: an underused window does not grow. `can_send_new` sends until the bytes in flight
    /// reach the window, so fewer before this acknowledgment means sending was not window-limited,
    /// unless the burst limit held it back.
    fn on_cc_ack(&mut self, acked: u64, prior_in_flight: u64, burst_limited: bool) {
        if prior_in_flight < self.cwnd && !burst_limited {
            return;
        }
        let mss = MAX_DATAGRAM as u64;
        if self.cwnd < self.ssthresh {
            self.cwnd += acked;
        } else {
            self.cwnd += (mss * acked / self.cwnd).max(1);
        }
    }

    fn on_cc_loss(&mut self) {
        self.ssthresh = (self.cwnd / 2).max(MINIMUM_WINDOW);
        self.cwnd = self.ssthresh;
    }

    /// Time adds to the burst credit at RFC 9002's pacing rate, 5/4 of the window per RTT.
    pub(super) fn refill_burst_credit(&mut self) {
        let elapsed = self.now_ms.saturating_sub(self.credit_refilled_ms);
        let earned = (self.cwnd * 5 / 4).saturating_mul(elapsed) / self.srtt_ms.max(1);
        // Under a byte, the time stays banked: flushes a millisecond apart on a long path would
        // otherwise each round it away.
        if earned > 0 {
            self.credit_refilled_ms = self.now_ms;
            self.burst_credit = self.burst_credit.saturating_add(earned).min(INITIAL_WINDOW);
        }
    }

    pub(super) fn can_send_new(&self) -> bool {
        self.bytes_in_flight < self.cwnd && self.burst_credit > 0
    }
}

/// PADDING, ACK and CONNECTION_CLOSE are not, per RFC 9002.
pub(super) fn is_ack_eliciting(f: &OutFrame) -> bool {
    !matches!(
        f,
        OutFrame::Frame(Frame::Padding(_) | Frame::Ack { .. } | Frame::ConnectionClose { .. })
    )
}

/// ACK and PADDING are never resent.
pub(super) fn is_retransmittable(f: &OutFrame) -> bool {
    let OutFrame::Frame(f) = f else {
        return true;
    };
    matches!(
        f,
        Frame::Crypto { .. }
            | Frame::ResetStream { .. }
            | Frame::StopSending { .. }
            | Frame::MaxData(_)
            | Frame::MaxStreamData { .. }
            | Frame::MaxStreams { .. }
            | Frame::HandshakeDone
            | Frame::RetireConnectionId(_)
    )
}

/// The packet number ranges an ACK frame acknowledges, largest first; None when one would go below
/// 0, which is found before any range is given out.
pub(super) fn ack_ranges(
    largest: u64,
    first_range: u64,
    ranges: &[(u64, u64)],
) -> Option<impl Iterator<Item = (u64, u64)> + '_> {
    let first_low = largest.checked_sub(first_range)?;
    ranges.iter().try_fold(first_low, |low, &(gap, len)| {
        low.checked_sub(gap.checked_add(2)?)?.checked_sub(len)
    })?;
    let mut low = first_low;
    let rest = ranges.iter().map(move |&(gap, len)| {
        let high = low - (gap + 2);
        low = high - len;
        (low, high)
    });
    Some(std::iter::once((first_low, largest)).chain(rest))
}

#[cfg(test)]
#[path = "../../tests/unit/conn/recovery.rs"]
mod tests;
