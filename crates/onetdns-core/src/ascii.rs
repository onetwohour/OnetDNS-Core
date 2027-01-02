pub fn push_decimal(out: &mut String, mut value: u32) {
    let (mut digits, mut at) = ([b'0'; 10], 10);
    while at == 10 || value > 0 {
        at -= 1;
        digits[at] += (value % 10) as u8;
        value /= 10;
    }
    push_ascii(out, &digits[at..]);
}

/// Digits alone: `parse` would also take a sign.
pub fn from_decimal<T: TryFrom<u64>>(digits: impl AsRef<[u8]>) -> Option<T> {
    let digits = digits.as_ref();
    let number = digits.iter().try_fold(0u64, |number, &digit| {
        let digit = char::from(digit).to_digit(10)?;
        number.checked_mul(10)?.checked_add(digit.into())
    });
    number
        .filter(|_| !digits.is_empty())
        .and_then(|number| T::try_from(number).ok())
}

pub fn push_ascii(out: &mut String, text: &[u8]) {
    out.push_str(std::str::from_utf8(text).unwrap_or_default());
}

#[cfg(test)]
#[path = "../tests/unit/ascii.rs"]
mod tests;
