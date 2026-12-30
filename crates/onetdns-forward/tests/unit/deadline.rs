use super::*;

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
    let deadline = Instant::now() + Duration::from_millis(10);
    assert_eq!(kept_try_until(Duration::from_secs(5), deadline), deadline);
}
