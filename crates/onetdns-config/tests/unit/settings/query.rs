use super::*;

#[test]
fn accepts_any_query_timeout_but_zero() {
    let mut config = Config::default();
    config.query_timeout_secs = 0;
    assert!(config.validate().is_err());

    config.query_timeout_secs = u64::MAX;
    assert!(
        config.validate().is_ok(),
        "시계가 담지 못하는 시간 제한도 받아야 합니다"
    );
}
