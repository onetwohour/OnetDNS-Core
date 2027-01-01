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

#[test]
fn a_window_counts_by_the_day_it_opens_on() {
    const WEDNESDAY: u32 = 3 * 1_440;
    let on_wednesdays = |start_min, end_min| {
        let window = TimeWindow {
            days: 1 << 3,
            start_min,
            end_min,
        };
        let open = (0..7 * 1_440).filter(|minute| window.contains(*minute));
        open.collect::<Vec<_>>()
    };
    let span = |from, to| (WEDNESDAY + from..WEDNESDAY + to).collect::<Vec<_>>();
    assert_eq!(on_wednesdays(0, 60), span(0, 60));
    assert_eq!(on_wednesdays(0, 1_440), span(0, 1_440));
    assert_eq!(on_wednesdays(22 * 60, 2 * 60), span(22 * 60, 26 * 60));
    let saturday_night = TimeWindow {
        days: 1 << 6,
        start_min: 22 * 60,
        end_min: 2 * 60,
    };
    assert!(saturday_night.contains(60) && !saturday_night.contains(1_440 + 60));
}
