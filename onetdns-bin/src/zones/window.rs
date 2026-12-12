//! How many requests to keep in flight to one peer, and how long to wait before sending one again:
//! as few as still get them all through in time, opened by one for each answer, so a burst leaves as
//! answers come back instead of at once, and resent on RFC 6298's timer.

use std::time::Duration;

/// Requests to one peer that a 16-bit message ID can tell apart.
pub(super) const MESSAGE_IDS: usize = 1 << 16;

/// The resend timeout until an answer has timed the round trip (RFC 6298).
pub(super) const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 6298 rounds a measured timeout up to this, so an answer that is late is not resent.
const MIN_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 6298 lets a backed-off timeout stop growing here.
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// Requests in flight to one peer, how long its answers take, and how many it answered since the
/// window last let requests go.
#[derive(Default)]
pub(super) struct Window {
    in_flight: usize,
    /// From sending a request to handling its answer, smoothed as RFC 6298 smooths round trips.
    round_trip: Option<Duration>,
    /// How far answers stray from `round_trip`, smoothed as RFC 6298 does.
    variation: Duration,
    /// Doublings of the timeout since an answer last timed a round trip.
    backoff: u32,
    answered: usize,
}

impl Window {
    /// How many more may go now. The window is the fewest in flight that still get `requests`
    /// requests through within `within` at this round trip (Little's law), one until the first
    /// answer, and no more than the message IDs. It grows by at most one for each answer since the
    /// last call, as TCP's slow start does (RFC 5681), and lets one go when nothing is in flight.
    pub(super) fn room(&mut self, requests: usize, within: Duration) -> usize {
        let grown = self
            .answered
            .saturating_mul(2)
            .max(usize::from(self.in_flight == 0));
        self.answered = 0;
        self.size(requests, within)
            .saturating_sub(self.in_flight)
            .min(grown)
    }

    fn size(&self, requests: usize, within: Duration) -> usize {
        let Some(round_trip) = self.round_trip else {
            return 1;
        };
        let needed = (requests as u128)
            .saturating_mul(round_trip.as_nanos())
            .div_ceil(within.as_nanos().max(1));
        usize::try_from(needed)
            .unwrap_or(MESSAGE_IDS)
            .clamp(1, MESSAGE_IDS)
    }

    pub(super) fn in_flight(&self) -> usize {
        self.in_flight
    }

    #[cfg(test)]
    pub(super) fn round_trip(&self) -> Option<Duration> {
        self.round_trip
    }

    pub(super) fn departed(&mut self) {
        self.in_flight += 1;
    }

    /// A request left flight, answered after `round_trip` or not at all. Only the answer to a
    /// request sent once times the round trip: one resent could be answering any copy (Karn's rule).
    pub(super) fn landed(&mut self, round_trip: Option<Duration>) {
        self.in_flight = self.in_flight.saturating_sub(1);
        let Some(sample) = round_trip else {
            return;
        };
        self.answered += 1;
        self.backoff = 0;
        let (smoothed, variation) = match self.round_trip {
            None => (sample, sample / 2),
            Some(smoothed) => (
                smoothed * 7 / 8 + sample / 8,
                self.variation * 3 / 4 + smoothed.abs_diff(sample) / 4,
            ),
        };
        self.round_trip = Some(smoothed);
        self.variation = variation;
    }

    /// How long to wait for an answer before sending a request again: RFC 6298's timeout from the
    /// round trips answers took, `initial` until one has, doubled for each expiry since.
    pub(super) fn timeout(&self, initial: Duration) -> Duration {
        let measured = match self.round_trip {
            None => initial,
            Some(smoothed) => smoothed
                .saturating_add(self.variation.saturating_mul(4))
                .max(MIN_TIMEOUT),
        };
        2u32.checked_pow(self.backoff)
            .and_then(|factor| measured.checked_mul(factor))
            .unwrap_or(MAX_TIMEOUT)
            .min(MAX_TIMEOUT)
    }

    /// A request went unanswered for `waited`. If that is the whole timeout, the timeout doubles and
    /// stays doubled until an answer times a round trip again: otherwise a peer slower than the
    /// timeout would have every request resent, and Karn's rule would leave its round trip never
    /// timed. Requests that time out together double it once, as TCP's single timer does.
    pub(super) fn expired(&mut self, waited: Duration, initial: Duration) {
        if waited >= self.timeout(initial) {
            self.backoff = self.backoff.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measured(round_trip: Duration) -> Window {
        Window {
            round_trip: Some(round_trip),
            ..Window::default()
        }
    }

    #[test]
    fn the_window_gets_its_requests_through_within_its_time() {
        let within = Duration::from_secs(10);
        let at = |round_trip_ms, requests| {
            measured(Duration::from_millis(round_trip_ms)).size(requests, within)
        };
        assert_eq!(
            Window::default().size(1_000_000, within),
            1,
            "첫 답이 오기 전에는 하나만 보냅니다"
        );
        assert_eq!(
            (at(1, 50_000), at(50, 50_000)),
            (5, 250),
            "요청 5만 개를 10초 안에 마치는 데 필요한 만큼만 함께 보냅니다"
        );
        assert_eq!(at(1, 50_001), 6, "모자라면 올려서 시간 안에 마칩니다");
        assert_eq!(at(50, 3), 1, "요청이 적으면 하나씩 보냅니다");
        assert_eq!(
            at(10_000, 1_000_000),
            MESSAGE_IDS,
            "메시지 ID 수보다 많이 보내지 않습니다"
        );
        assert_eq!(
            (
                measured(Duration::from_millis(1)).size(1, Duration::ZERO),
                measured(Duration::MAX).size(usize::MAX, within)
            ),
            (MESSAGE_IDS, MESSAGE_IDS),
            "주어진 시간이 0이거나 곱이 넘쳐도 메시지 ID 수에서 멈춥니다"
        );

        let mut window = Window {
            in_flight: 2,
            ..Window::default()
        };
        window.landed(Some(Duration::from_millis(80)));
        window.landed(Some(Duration::from_millis(160)));
        assert_eq!(
            (window.in_flight, window.round_trip),
            (0, Some(Duration::from_millis(90))),
            "응답 시간은 RFC 6298 처럼 새 값을 1/8 만큼 반영합니다"
        );
        window.landed(None);
        assert_eq!(
            (window.in_flight, window.round_trip),
            (0, Some(Duration::from_millis(90))),
            "답 없이 끝난 요청은 응답 시간을 바꾸지 않습니다"
        );
    }

    #[test]
    fn the_window_opens_by_one_for_each_answer() {
        // At this round trip, 1000 requests within a second need 10 in flight.
        let within = Duration::from_secs(1);
        let round_trip = Duration::from_millis(10);
        let mut window = Window::default();
        assert_eq!(
            window.room(1000, within),
            1,
            "나가 있는 요청이 없으면 하나를 보냅니다"
        );
        window.departed();
        assert_eq!(
            window.room(1000, within),
            0,
            "답이 오기 전에는 더 보내지 않습니다"
        );

        let mut rooms = Vec::new();
        let mut sent = 1;
        for _ in 0..4 {
            for _ in 0..sent {
                window.landed(Some(round_trip));
            }
            sent = window.room(1000, within);
            rooms.push(sent);
            for _ in 0..sent {
                window.departed();
            }
        }
        assert_eq!(
            rooms,
            [2, 4, 8, 10],
            "답 하나마다 창이 하나씩 넓어지되, 리틀의 법칙이 정한 크기를 넘지 않습니다"
        );

        for _ in 0..3 {
            window.landed(Some(round_trip));
        }
        assert_eq!(window.room(1000, within), 3);
        assert_eq!(
            window.room(1000, within),
            0,
            "답으로 넓힌 몫은 그때 쓰지 않으면 사라집니다"
        );

        for _ in 0..window.in_flight() {
            window.landed(None);
        }
        assert_eq!(
            window.room(1000, within),
            1,
            "답 없이 끝난 요청은 창을 넓히지 않습니다"
        );
    }

    #[test]
    fn the_timeout_follows_rfc_6298() {
        let initial = Duration::from_millis(300);
        let mut window = Window::default();
        assert_eq!(
            window.timeout(initial),
            initial,
            "답이 응답 시간을 재기 전에는 처음 값을 씁니다"
        );
        window.expired(initial, initial);
        window.expired(initial, initial);
        assert_eq!(
            window.timeout(initial),
            initial * 2,
            "함께 만료된 요청들은 시간을 한 번만 두 배로 늘려야 합니다"
        );
        window.expired(initial * 2, initial);
        assert_eq!(
            window.timeout(initial),
            initial * 4,
            "늘린 시간을 다 기다린 요청이 만료되면 다시 두 배로 늘려야 합니다"
        );

        window.departed();
        window.landed(Some(Duration::from_millis(500)));
        assert_eq!(
            window.timeout(initial),
            Duration::from_millis(1500),
            "첫 표본에는 그 절반을 흔들림으로 두고, 응답 시간을 잰 답은 백오프를 되돌려야 합니다"
        );
        window.departed();
        window.landed(Some(Duration::from_millis(300)));
        // RTTVAR 3/4 x 250 + 1/4 x |500 - 300| = 237.5ms, SRTT 7/8 x 500 + 1/8 x 300 = 475ms.
        assert_eq!(window.timeout(initial), Duration::from_micros(1_425_000));
        window.departed();
        window.landed(None);
        window.expired(Duration::from_micros(1_425_000), initial);
        assert_eq!(
            window.timeout(initial),
            Duration::from_micros(2_850_000),
            "답 없이 끝난 요청은 백오프를 되돌리지 않습니다"
        );
        // 1.425s doubled six times would be 91.2s.
        for _ in 0..5 {
            window.expired(Duration::MAX, initial);
        }
        assert_eq!(
            window.timeout(initial),
            MAX_TIMEOUT,
            "늘린 값은 상한에서 멈춰야 합니다"
        );
        for _ in 0..100 {
            window.expired(Duration::MAX, initial);
        }
        assert_eq!(
            window.timeout(initial),
            MAX_TIMEOUT,
            "배수가 넘칠 만큼 늘려도 상한에 머물러야 합니다"
        );

        let mut near = Window::default();
        near.departed();
        near.landed(Some(Duration::from_millis(1)));
        assert_eq!(
            near.timeout(initial),
            MIN_TIMEOUT,
            "잰 값은 하한보다 짧게 잡지 않습니다"
        );
    }
}
