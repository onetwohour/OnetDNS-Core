use super::*;

#[test]
fn clock_time_is_in_range() {
    for when in [UNIX_EPOCH, SystemTime::now()] {
        let (hour, minute, second) = local_clock(when);
        assert!(hour < 24 && minute < 60 && second < 60);
    }
}

#[test]
fn policy_time_stays_in_one_week() {
    let value = local_minute_of_week(UNIX_EPOCH);
    assert!(value < 7 * 1_440);
}

#[test]
fn minute_of_week_round_trips_weekday_and_minute() {
    let now = SystemTime::now();
    let (weekday, minute) = local_weekday_minute(now);
    let folded = local_minute_of_week(now);
    assert_eq!(folded / 1_440, u32::from(weekday));
    assert_eq!(folded % 1_440, u32::from(minute));
}
