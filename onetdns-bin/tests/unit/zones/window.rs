use super::*;

impl Window {
    pub(crate) fn round_trip(&self) -> Option<Duration> {
        self.round_trip
    }

    pub(crate) fn limit(&self) -> Option<usize> {
        self.limit
    }
}

fn measured(round_trip: Duration) -> Window {
    Window {
        fastest: Some(round_trip),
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

#[test]
fn the_window_is_sized_by_the_fastest_round_trip_since_it_last_emptied() {
    let within = Duration::from_secs(1);
    let mut window = Window::default();
    for _ in 0..3 {
        window.departed();
    }
    window.landed(Some(Duration::from_millis(10)));
    window.landed(Some(Duration::from_millis(40)));
    assert_eq!(
        window.size(1000, within),
        10,
        "대상의 큐에서 기다린 시간만큼 창을 넓히지 않습니다"
    );
    window.landed(Some(Duration::from_millis(40)));
    assert_eq!(
        window.size(1000, within),
        40,
        "창이 비면 마지막 답의 응답 시간에서 다시 잽니다"
    );
}

#[test]
fn a_loss_halves_the_window_once_for_each_congestion() {
    let start = Instant::now();
    let second = Duration::from_secs(1);
    let mut window = measured(Duration::from_millis(10));
    for _ in 0..100 {
        window.departed();
    }
    window.lost(start, start + second);
    assert_eq!(
        (window.limit, window.in_flight),
        (Some(50), 99),
        "잃으면 나가 있던 수의 절반으로 창을 줄여야 합니다"
    );
    window.lost(start + Duration::from_millis(1), start + second * 2);
    assert_eq!(
        window.limit,
        Some(50),
        "줄이기 전에 보낸 요청을 잃은 것은 같은 혼잡이라 다시 줄이지 않습니다"
    );
    window.lost(start + second, start + second * 3);
    assert_eq!(
        window.limit,
        Some(49),
        "줄인 뒤에 보낸 요청을 잃으면 다시 줄여야 합니다"
    );

    let mut limited = Window {
        limit: Some(10),
        in_flight: 8,
        answered: 5,
        ..measured(Duration::from_millis(10))
    };
    assert_eq!(
        limited.room(1_000_000, second),
        2,
        "답으로 넓힌 몫이 있어도 상한을 넘겨 보내지 않습니다"
    );

    let mut full = Window {
        limit: Some(4),
        in_flight: 4,
        ..measured(Duration::from_millis(10))
    };
    let mut half_full = Window {
        limit: Some(4),
        in_flight: 2,
        ..measured(Duration::from_millis(10))
    };
    for window in [&mut full, &mut half_full] {
        for _ in 0..4 {
            window.landed(Some(Duration::from_millis(10)));
            window.departed();
        }
    }
    assert_eq!(
        (full.limit, half_full.limit),
        (Some(5), Some(4)),
        "상한까지 찬 창에만 상한만큼 답이 오면 상한을 하나 늘려야 합니다"
    );
}

/// A peer `round_trip` away that answers one request at a time, `service` apart, and keeps at
/// most `buffer` waiting: a request that arrives to a full buffer is lost.
struct Peer {
    service: Duration,
    round_trip: Duration,
    buffer: usize,
}

#[derive(Debug, Default)]
struct Burst {
    /// First sends the peer dropped.
    lost: usize,
    finished: Duration,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    /// A request reaches the peer, and whether it is a first send.
    Arrive(usize, bool),
    Served,
    Answer(usize),
    Due(usize),
}

/// Sends `requests` to `peer` as NOTIFY does: let in as the window has room to send them all
/// within the timeout, resent on the timeout up to five times, and out of the window once
/// resent.
fn send_burst(peer: &Peer, requests: usize) -> Burst {
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, VecDeque};

    #[derive(Clone, Copy, Default)]
    struct Request {
        sent: Duration,
        transmissions: u8,
        due: Duration,
        done: bool,
    }
    let start = Instant::now();
    let half = peer.round_trip / 2;
    let mut events = BinaryHeap::new();
    let mut order = 0u64;
    let mut at = |events: &mut BinaryHeap<Reverse<(Duration, u64, Event)>>, time, event| {
        order += 1;
        events.push(Reverse((time, order, event)));
    };
    let mut window = Window::default();
    let mut waiting: VecDeque<usize> = (0..requests).collect();
    let mut state = vec![Request::default(); requests];
    let mut queue = VecDeque::new();
    let (mut burst, mut finished, mut now) = (0, 0, Duration::ZERO);
    let mut outcome = Burst::default();
    loop {
        burst = burst.max(window.in_flight() + waiting.len());
        let room = window.room(burst, window.timeout(INITIAL_TIMEOUT));
        for id in waiting.drain(..room.min(waiting.len())) {
            window.departed();
            let due = now + window.timeout(INITIAL_TIMEOUT);
            state[id] = Request {
                sent: now,
                transmissions: 1,
                due,
                done: false,
            };
            at(&mut events, now + half, Event::Arrive(id, true));
            at(&mut events, due, Event::Due(id));
        }
        if finished == requests {
            outcome.finished = now;
            return outcome;
        }
        let Reverse((time, _, event)) = events.pop().expect("a request is still out");
        now = time;
        match event {
            Event::Arrive(_, first) if queue.len() > peer.buffer => {
                outcome.lost += usize::from(first);
            }
            Event::Arrive(id, _) => {
                queue.push_back(id);
                if queue.len() == 1 {
                    at(&mut events, now + peer.service, Event::Served);
                }
            }
            Event::Served => {
                let id = queue.pop_front().expect("one is being served");
                at(&mut events, now + half, Event::Answer(id));
                if !queue.is_empty() {
                    at(&mut events, now + peer.service, Event::Served);
                }
            }
            Event::Answer(id) => {
                let request = &mut state[id];
                if !request.done {
                    request.done = true;
                    finished += 1;
                    if request.transmissions == 1 {
                        window.landed(Some(now - request.sent));
                    }
                }
            }
            Event::Due(id) => {
                let request = &mut state[id];
                if request.done || request.due != now {
                    continue;
                }
                window.expired(now - request.sent, INITIAL_TIMEOUT);
                if request.transmissions > 5 {
                    request.done = true;
                    finished += 1;
                    continue;
                }
                if request.transmissions == 1 {
                    window.lost(start + request.sent, start + now);
                }
                request.transmissions += 1;
                request.sent = now;
                request.due = now + window.timeout(INITIAL_TIMEOUT);
                at(&mut events, now + half, Event::Arrive(id, false));
                at(&mut events, request.due, Event::Due(id));
            }
        }
    }
}

#[test]
fn a_peer_slower_than_the_burst_is_kept_busy_without_losing_a_request() {
    // Answers 10,000 a second and keeps 250 waiting, as a default Linux receive buffer holds
    // small datagrams; 50,000 within a second's timeout is five times what it answers.
    let peer = Peer {
        service: Duration::from_micros(100),
        round_trip: Duration::from_millis(1),
        buffer: 250,
    };
    let burst = send_burst(&peer, 50_000);
    assert_eq!(
        burst.lost, 0,
        "대상의 큐가 늘린 응답 시간만큼 창을 넓혀 대상의 수신 버퍼를 넘기면 안 됩니다"
    );
    assert!(
        burst.finished < Duration::from_millis(5_100),
        "대상이 처리하는 만큼은 쉬지 않고 보내야 합니다: {:?}",
        burst.finished
    );
}
