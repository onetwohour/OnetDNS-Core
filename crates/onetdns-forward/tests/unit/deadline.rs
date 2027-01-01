use super::*;

#[test]
fn a_query_goes_out_again_after_waits_that_double() {
    let sent = Instant::now();
    let measured = Duration::from_millis(150);
    for (usual, first) in [(None, INITIAL_RTO), (Some(measured), measured)] {
        let mut resend = Resend::new(usual, sent);
        let mut at = sent;
        for doublings in 0..4 {
            at += first * (1 << doublings);
            assert_eq!(resend.at(), at);
            assert!(!resend.due(at - Duration::from_nanos(1)));
            assert!(resend.due(at));
        }
    }
}

#[test]
fn a_query_overdue_goes_out_once() {
    let sent = Instant::now();
    let mut resend = Resend::new(None, sent);
    let late = sent + 10 * INITIAL_RTO;
    assert!(resend.due(late));
    assert!(!resend.due(late));
    assert_eq!(resend.at(), late + 2 * INITIAL_RTO);
}

#[test]
fn a_kept_connection_is_given_one_retransmission_and_a_round_trip() {
    assert_eq!(silence_limit(Duration::ZERO), INITIAL_RTO);
    assert_eq!(
        silence_limit(Duration::from_millis(100)),
        Duration::from_millis(1100)
    );
    assert_eq!(
        silence_limit(Duration::from_millis(500)),
        Duration::from_secs(2),
        "RFC 6298 의 첫 RTO 는 왕복 세 번입니다"
    );
    assert_eq!(silence_limit(Duration::MAX), Duration::MAX);
    let now = Instant::now();
    let deadline = now + Duration::from_millis(10);
    let until = kept_try_until(Duration::from_secs(5), deadline, now);
    assert_eq!(until, deadline);
}
