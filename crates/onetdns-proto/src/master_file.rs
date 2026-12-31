/// Text that ends inside parentheses still passes its last piece on, so a cut file shows.
pub fn for_each_logical_line<E>(
    text: &str,
    mut emit: impl FnMut(bool, &str) -> Result<(), E>,
) -> Result<(), E> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut record = String::new();
    let mut open = false;
    let mut omits_owner = false;
    let mut depth = 0i64;
    for line in text.lines() {
        let content;
        (depth, content) = append_tokens(line, &mut record, depth);
        if !open {
            if !content {
                continue;
            }
            open = true;
            omits_owner = line.starts_with([' ', '\t']);
        }
        if depth <= 0 {
            depth = 0;
            emit(omits_owner, &record)?;
            record.clear();
            open = false;
        }
    }
    if open {
        emit(omits_owner, &record)?;
    }
    Ok(())
}

fn append_tokens(line: &str, out: &mut String, mut depth: i64) -> (i64, bool) {
    let mut quoted = false;
    let mut content = false;
    let mut token_ended = true;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if !quoted {
            match c {
                ';' => break,
                '(' | ')' => {
                    depth = depth.saturating_add(if c == '(' { 1 } else { -1 });
                    content = true;
                    token_ended = true;
                    continue;
                }
                _ if c.is_whitespace() => {
                    token_ended = true;
                    continue;
                }
                _ => {}
            }
        }
        content = true;
        if std::mem::take(&mut token_ended) && !out.is_empty() {
            out.push(' ');
        }
        out.push(c);
        match c {
            '\\' => out.extend(chars.next()),
            '"' => quoted = !quoted,
            _ => {}
        }
    }
    (depth, content)
}

#[cfg(test)]
#[path = "../tests/unit/master_file.rs"]
mod tests;
