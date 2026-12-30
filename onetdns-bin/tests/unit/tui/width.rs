use super::*;

#[test]
fn the_ranges_are_sorted_and_apart() {
    for table in [WIDE, ZERO] {
        for range in table {
            assert!(range.0 <= range.1, "{range:x?}");
        }
        for pair in table.windows(2) {
            assert!(pair[0].1 < pair[1].0, "{pair:x?}");
        }
    }
}

#[test]
/// The widths a terminal that follows Unicode East Asian Width gives these characters.
fn characters_take_the_columns_a_terminal_gives_them() {
    for (ch, width) in [
        ('a', 1),
        ('…', 1),
        ('◆', 1),
        ('━', 1),
        ('ｱ', 1),
        ('☀', 1),
        ('🌡', 1),
        ('가', 2),
        ('　', 2),
        ('Ａ', 2),
        ('☕', 2),
        ('😀', 2),
        ('🚀', 2),
        ('🛟', 2),
        ('🫠', 2),
        ('\u{301}', 0),
        ('\u{200D}', 0),
        ('\u{FE0F}', 0),
        ('\u{1161}', 0),
        ('\u{3099}', 0),
    ] {
        assert_eq!(char_width(ch), width, "U+{:04X}", u32::from(ch));
    }
}
