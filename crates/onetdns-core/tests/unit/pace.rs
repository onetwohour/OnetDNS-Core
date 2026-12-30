use super::*;

#[test]
fn moved_bytes_earn_their_part_of_the_time_and_never_more_than_all_of_it() {
    let start = Instant::now();
    let mut pace = Pace::default();
    assert_eq!(pace.by(), None);

    pace.moved(1, start);
    assert_eq!(pace.by(), Some(start + MESSAGE_DEADLINE));

    let half = MAX_DNS_WIRE_LEN.div_ceil(2);
    let earned = MESSAGE_DEADLINE * half as u32 / MAX_DNS_WIRE_LEN as u32;
    let later = start + MESSAGE_DEADLINE * 3 / 4;
    pace.moved(half, later);
    assert_eq!(pace.by(), Some(start + MESSAGE_DEADLINE + earned));

    pace.moved(MAX_DNS_WIRE_LEN, later);
    assert_eq!(pace.by(), Some(later + MESSAGE_DEADLINE));

    pace.rest();
    assert_eq!(pace.by(), None);
    pace.begin(later);
    assert_eq!(pace.by(), Some(later + MESSAGE_DEADLINE));
}
