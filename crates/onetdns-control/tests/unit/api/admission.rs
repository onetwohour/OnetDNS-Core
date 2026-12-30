use super::*;
use std::time::Duration;

use onetdns_core::pace::MESSAGE_DEADLINE;

use crate::api::testing::{control_error_count, TEST_REQUEST_BYTES};

fn peer() -> SocketAddr {
    "192.0.2.1:50000".parse().unwrap()
}

/// Gives `arriving` the bytes and returns whether the request is whole, or None once it is turned
/// away.
fn give(arriving: &mut Arriving, bytes: &[u8]) -> Option<bool> {
    let limit = arriving.received.share().room() + arriving.received.share().held();
    let taken = arriving.take(bytes, limit, Instant::now(), peer());
    taken.ok()
}

#[test]
/// It is whole once its head and Content-Length say so, however it is cut, and keeps nothing of
/// what follows it.
fn a_request_is_whole_once_its_head_and_length_say_so() {
    let request = b"POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n{}{}";
    for piece in [1, 7, request.len()] {
        let budget = Arc::new(Budget::new(TEST_REQUEST_BYTES));
        let mut arriving = Arriving::new(&budget);
        assert!(!arriving.begun());
        let mut pieces = request.chunks(piece).peekable();
        while let Some(bytes) = pieces.next() {
            let whole = arriving.take(bytes, budget.limit(), Instant::now(), peer());
            assert_eq!(whole.ok(), Some(pieces.peek().is_none()), "{piece}바이트씩");
            assert!(arriving.begun());
        }
        let received = arriving.into_received();
        assert_eq!(&*received, request);
        assert_eq!(budget.used(), received.share().held());
    }

    let budget = Arc::new(Budget::new(TEST_REQUEST_BYTES));
    let mut arriving = Arriving::new(&budget);
    let (head, body) = request.split_at(request.len() - 4);
    assert_eq!(give(&mut arriving, head), Some(false));
    let more = [body, b"next".as_slice()].concat();
    assert_eq!(give(&mut arriving, &more), Some(true));
    assert_eq!(&*arriving.into_received(), request);
}

#[test]
/// A request keeps its part of the memory for requests however full that is, and is turned
/// away once it would need more with no room left.
fn a_request_keeps_its_part_of_a_full_budget() {
    // Two shares make a part of 32 bytes, and the other share holds all 64.
    let budget = Arc::new(Budget::new(64));
    let other = Share::new(budget.clone());
    assert!(other.resize(0, 64));
    let mut arriving = Arriving::new(&budget);
    let now = Instant::now();
    let within = arriving.take(b"GET / HTTP/1.1\r\n", TEST_REQUEST_BYTES, now, peer());
    assert_eq!(
        within.ok(),
        Some(false),
        "찬 예산에서 몫 안의 요청을 돌려보냈습니다"
    );
    let before = control_error_count("request_budget");
    let past = arriving.take(
        b"Host: localhost\r\nX: y\r\n",
        TEST_REQUEST_BYTES,
        now,
        peer(),
    );
    assert!(matches!(past, Err(Halt::Overloaded)));
    assert!(control_error_count("request_budget") > before);
    assert!(
        arriving.received.share().held() <= 32,
        "몫을 넘어 쥐었습니다"
    );
}

#[test]
/// One that grew into room left gives it up once others need their parts.
fn an_overspent_budget_turns_away_the_request_past_its_part() {
    let budget = Arc::new(Budget::new(64));
    let now = Instant::now();
    let mut large = Arriving::new(&budget);
    let taken = large.take(&[b'G'; 60], TEST_REQUEST_BYTES, now, peer());
    assert_eq!(taken.ok(), Some(false));
    let mut small = Arriving::new(&budget);
    let taken = small.take(&[b'G'; 30], TEST_REQUEST_BYTES, now, peer());
    assert_eq!(taken.ok(), Some(false));

    let past = large.take(b"", TEST_REQUEST_BYTES, now, peer());
    assert!(
        matches!(past, Err(Halt::Overloaded)),
        "몫을 넘게 쥔 요청을 돌려보내지 않았습니다"
    );
    let within = small.take(b"", TEST_REQUEST_BYTES, now, peer());
    assert_eq!(within.ok(), Some(false), "몫 안의 요청을 돌려보냈습니다");
}

#[test]
/// Bytes that trickle in earn little time, so a slow request ends however long its head may get.
fn a_request_must_keep_coming() {
    let budget = Arc::new(Budget::new(TEST_REQUEST_BYTES));
    let mut arriving = Arriving::new(&budget);
    assert_eq!(arriving.by(), None, "시작하지 않은 요청에 기한이 있습니다");
    let start = Instant::now();
    let mut now = start;
    let mut trickled = 0;
    while arriving.by().is_none_or(|by| now < by) {
        assert!(arriving.take(b"G", budget.limit(), now, peer()).is_ok());
        now += Duration::from_secs(1);
        trickled += 1;
        assert!(trickled < 100, "느린 요청이 끝나지 않습니다");
    }
    assert!(now - start <= MESSAGE_DEADLINE + Duration::from_secs(1));
}

#[test]
fn malformed_framing_is_left_to_the_parser() {
    let oversize = format!(
        "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        TEST_REQUEST_BYTES + 1
    );
    for request in [
        b"POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n".as_slice(),
        b"POST / HTTP/1.1\r\nContent-Length: nope\r\n\r\n".as_slice(),
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        oversize.as_bytes(),
    ] {
        let header_end = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert_eq!(
            control_request_required_bytes(request, header_end, TEST_REQUEST_BYTES),
            header_end
        );
    }
}

#[test]
/// Only new bytes are searched for the end of the head, so it must still be found when reads
/// split it; from then on the head gives the request's length.
fn a_request_head_split_across_reads_is_found() {
    let request =
        b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n{}{}";
    let head_end = request.len() - 4;
    let mut scan = RequestScan::Head { searched: 0 };
    for end in 0..=request.len() {
        let expected = if end < head_end {
            TEST_REQUEST_BYTES
        } else {
            request.len()
        };
        assert_eq!(
            scan.required(&request[..end], TEST_REQUEST_BYTES),
            expected,
            "{end}바이트까지 받았을 때"
        );
    }
}
