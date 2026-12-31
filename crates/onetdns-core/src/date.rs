const DAY: i64 = 86_400;
const YEAR_10000: i64 = 253_402_300_800;

pub fn unix_from_digits(text: &[u8; 14]) -> Option<i64> {
    if !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let pair = |at: usize| i64::from(text[at] - b'0') * 10 + i64::from(text[at + 1] - b'0');
    let date = (pair(0) * 100 + pair(2), pair(4), pair(6));
    let (hour, minute, second) = (pair(8), pair(10), pair(12));
    let days = days_from_civil(date);
    // A leap second is second 60.
    let shown = civil_from_days(days) == date && hour < 24 && minute < 60 && second <= 60;
    let unix = days * DAY + hour * 3600 + minute * 60 + second;
    (shown && unix < YEAR_10000).then_some(unix)
}

pub fn digits_from_unix(unix: i64) -> [u8; 14] {
    let [year, month, day, hour, minute, second] = utc_from_unix(unix);
    let pairs = [year / 100, year % 100, month, day, hour, minute, second];
    let mut text = [b'0'; 14];
    for (digits, pair) in text.chunks_exact_mut(2).zip(pairs) {
        digits[0] += (pair / 10) as u8;
        digits[1] += (pair % 10) as u8;
    }
    text
}

pub fn utc_from_unix(unix: i64) -> [i64; 6] {
    let (year, month, day) = civil_from_days(unix.div_euclid(DAY));
    let second = unix.rem_euclid(DAY);
    let (hour, minute) = (second / 3600, second % 3600 / 60);
    [year, month, day, hour, minute, second % 60]
}

/// Years start in March here, so the leap day is last.
fn days_from_civil((year, month, day): (i64, i64, i64)) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month = (month + 9) % 12;
    let day_of_year = (153 * month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
#[path = "../tests/unit/date.rs"]
mod tests;
