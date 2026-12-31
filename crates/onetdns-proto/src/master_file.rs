const PLAIN: [bool; 256] = {
    let mut plain = [false; 256];
    let mut byte = b'!';
    while byte <= b'~' {
        plain[byte as usize] = !matches!(byte, b'"' | b'(' | b')' | b';' | b'\\');
        byte += 1;
    }
    plain
};

pub fn for_each_record<'t, E>(
    text: &'t str,
    mut emit: impl FnMut(bool, &[&'t str]) -> Result<(), E>,
) -> Result<(), E> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let (mut fields, mut depth) = (Vec::new(), 0);
    let mut omits_owner = false;
    for line in text.lines() {
        if depth == 0 {
            omits_owner = line.starts_with([' ', '\t']);
        }
        split_line(line, &mut depth, |field| fields.push(field));
        if depth == 0 && !fields.is_empty() {
            emit(omits_owner, &fields)?;
            fields.clear();
        }
    }
    if fields.is_empty() {
        return Ok(());
    }
    emit(omits_owner, &fields)
}

pub fn fields(text: &str) -> Option<Vec<&str>> {
    let (mut fields, mut depth) = (Vec::new(), 0);
    let whole = text
        .lines()
        .all(|line| split_line(line, &mut depth, |field| fields.push(field)));
    (whole && depth == 0).then_some(fields)
}

pub fn read_string(field: &str, out: &mut Vec<u8>) -> Option<()> {
    out.reserve(field.len());
    let (mut rest, mut quoted) = (field.as_bytes(), false);
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'"' => quoted = !quoted,
            b'\\' => {
                let (byte, after) = unescape(after)?;
                out.push(byte);
                rest = after;
            }
            _ => out.push(byte),
        }
    }
    (!quoted).then_some(())
}

pub(crate) fn unescape(after: &[u8]) -> Option<(u8, &[u8])> {
    if let &[a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', ref rest @ ..] = after {
        let value = [a, b, c]
            .iter()
            .fold(0, |value, digit| value * 10 + u16::from(digit - b'0'));
        return Some((u8::try_from(value).ok()?, rest));
    }
    let (&byte, rest) = after.split_first()?;
    (!byte.is_ascii_digit()).then_some((byte, rest))
}

/// `depth` counts the parentheses still open; false when a comment ends the line.
pub fn split_line<'t>(line: &'t str, depth: &mut usize, mut on_field: impl FnMut(&'t str)) -> bool {
    let width_at = |at: usize| line[at..].chars().next().map_or(0, char::len_utf8);
    let bytes = line.as_bytes();
    let (mut at, mut field, mut quoted) = (0, None, false);
    while let Some(&byte) = bytes.get(at) {
        let plain = bytes[at..]
            .iter()
            .take_while(|&&byte| PLAIN[usize::from(byte)]);
        let mut next = at + plain.count();
        if next == at {
            next += width_at(at);
            let ends_field = match byte {
                b'"' => {
                    quoted = !quoted;
                    false
                }
                b'\\' => {
                    next += width_at(next);
                    false
                }
                _ if quoted => false,
                b'(' | b')' | b';' => true,
                _ => line[at..].starts_with(char::is_whitespace),
            };
            if ends_field {
                if let Some(start) = field.take() {
                    on_field(&line[start..at]);
                }
                match byte {
                    b'(' => *depth += 1,
                    b')' => *depth = depth.saturating_sub(1),
                    b';' => return false,
                    _ => {}
                }
                at = next;
                continue;
            }
        }
        field.get_or_insert(at);
        at = next;
    }
    if let Some(start) = field {
        on_field(&line[start..]);
    }
    true
}

#[cfg(test)]
#[path = "../tests/unit/master_file.rs"]
mod tests;
