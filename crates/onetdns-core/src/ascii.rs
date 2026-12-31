pub fn push_decimal(out: &mut String, mut value: u32) {
    let (mut digits, mut at) = ([b'0'; 10], 10);
    while at == 10 || value > 0 {
        at -= 1;
        digits[at] += (value % 10) as u8;
        value /= 10;
    }
    push_ascii(out, &digits[at..]);
}

pub fn push_ascii(out: &mut String, text: &[u8]) {
    out.push_str(std::str::from_utf8(text).unwrap_or_default());
}

#[cfg(test)]
#[path = "../tests/unit/ascii.rs"]
mod tests;
