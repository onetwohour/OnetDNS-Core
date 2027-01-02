use super::*;

#[test]
fn known_times_convert_both_ways() {
    for (digits, unix, utc) in [
        (b"19700101000000", 0, [1970, 1, 1, 0, 0, 0]),
        (b"20000101000000", 946_684_800, [2000, 1, 1, 0, 0, 0]),
        (b"20000229000000", 951_782_400, [2000, 2, 29, 0, 0, 0]),
        (b"20231114221320", 1_700_000_000, [2023, 11, 14, 22, 13, 20]),
        (b"20260901000000", 1_788_220_800, [2026, 9, 1, 0, 0, 0]),
        (
            b"21060207062815",
            i64::from(u32::MAX),
            [2106, 2, 7, 6, 28, 15],
        ),
        (b"19691231235959", -1, [1969, 12, 31, 23, 59, 59]),
        (b"00000101000000", -62_167_219_200, [0, 1, 1, 0, 0, 0]),
        (
            b"99991231235959",
            253_402_300_799,
            [9999, 12, 31, 23, 59, 59],
        ),
    ] {
        assert_eq!(unix_from_digits(digits), Some(unix));
        assert_eq!(utc_from_unix(unix), utc);
        assert_eq!(&digits_from_unix(unix), digits);
    }
}

#[test]
fn every_day_of_four_centuries_follows_the_one_before() {
    let mut previous = (1599, 12, 31);
    let first = days_from_civil((1600, 1, 1));
    for day in first..first + 146_097 {
        let date = civil_from_days(day);
        assert_eq!(days_from_civil(date), day);
        let (year, month, day) = previous;
        let leap = year % 4 == 0 && year % 100 != 0 || year % 400 == 0;
        let next = match (month, day) {
            (2, 28) if leap => (year, 2, 29),
            (12, 31) => (year + 1, 1, 1),
            (2, 28..) | (4 | 6 | 9 | 11, 30) | (_, 31) => (year, month + 1, 1),
            _ => (year, month, day + 1),
        };
        assert_eq!(date, next, "{previous:?} 다음");
        previous = date;
    }
    assert_eq!(previous, (1999, 12, 31));
}

#[test]
fn a_time_no_clock_shows_is_refused() {
    for digits in [b"20161231235960", b"20170101000000"] {
        assert_eq!(
            unix_from_digits(digits),
            Some(1_483_228_800),
            "윤초와 그다음"
        );
    }
    for digits in [
        b"20260001000000",
        b"20261301000000",
        b"20260100000000",
        b"20260132000000",
        b"20260431000000",
        b"20260229000000",
        b"21000229000000",
        b"20260101240000",
        b"20260101006000",
        b"20260101000061",
        b"99991231235960",
        b"2026010100000 ",
        b"+2026010100000",
        b"2026010100000:",
    ] {
        assert_eq!(unix_from_digits(digits), None, "{digits:?}");
    }
}
