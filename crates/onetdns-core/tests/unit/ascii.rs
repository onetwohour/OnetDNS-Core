use super::*;

#[test]
fn a_number_is_written_as_the_standard_library_writes_it() {
    let around = (0..10).map(|power| 10u32.pow(power));
    let around = around.flat_map(|number| [number - 1, number, number + 1]);
    for number in around.chain([u32::MAX - 1, u32::MAX]) {
        let mut text = "ttl ".to_string();
        push_decimal(&mut text, number);
        assert_eq!(text, format!("ttl {number}"));
    }
}

#[test]
fn a_number_is_read_from_digits_alone() {
    for (digits, number) in [("0", 0), ("9", 9), ("007", 7), ("65535", u16::MAX)] {
        assert_eq!(from_decimal(digits), Some(number), "{digits}");
    }
    for refused in ["", "/", ":", "1/", "1:", "+1", "-1", " 1", "1 ", "65536"] {
        assert_eq!(from_decimal::<u16>(refused), None, "{refused}");
    }
    let is_digit = |byte: &u8| from_decimal::<u8>([*byte]).is_some();
    let digits: Vec<u8> = (0..=u8::MAX).filter(is_digit).collect();
    assert_eq!(digits, b"0123456789");
    assert_eq!(from_decimal("18446744073709551615"), Some(u64::MAX));
    for too_large in ["18446744073709551616", "99999999999999999999"] {
        assert_eq!(from_decimal::<u64>(too_large), None, "{too_large}");
    }
}
