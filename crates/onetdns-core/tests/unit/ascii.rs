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
