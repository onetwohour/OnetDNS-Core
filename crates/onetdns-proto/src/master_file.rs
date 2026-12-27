//! Logical lines of RFC 1035 master file text.

/// Calls `emit` with each logical line of `text` and whether it began with whitespace, which means
/// the record leaves out its owner. Comments are dropped, parentheses join the physical lines of one
/// record, as long records like SOA use, and one space stands between two tokens. Inside quotes or
/// after a backslash, whitespace, `;`, `(`, and `)` are text and stay. A leading BOM is dropped. If
/// the text ends with a parenthesis still open, the last piece is passed on anyway; swallowing it
/// would let a truncated file pass silently.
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

/// Appends the tokens of `line`. Returns the parenthesis depth after it, and whether it held
/// anything but whitespace and a comment.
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
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        for_each_logical_line(text, |omits_owner, line| -> Result<(), ()> {
            out.push((omits_owner, line.to_string()));
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn comments_and_blank_lines_are_dropped() {
        assert_eq!(
            lines("; header\n\n   \nwww A 192.0.2.1 ; web\n  ; indented comment\n"),
            vec![(false, "www A 192.0.2.1".to_string())]
        );
    }

    #[test]
    fn parentheses_join_lines_and_the_first_decides_the_owner() {
        let text = "@ SOA ns host (\n  1 ; serial\n  7200 )\n  NS ns\n";
        let got = lines(text);
        assert_eq!(got.len(), 2);
        assert!(!got[0].0);
        assert_eq!(
            got[0].1.split_whitespace().collect::<Vec<_>>(),
            ["@", "SOA", "ns", "host", "1", "7200"]
        );
        assert_eq!(got[1], (true, "NS ns".to_string()));
    }

    #[test]
    /// A TXT string may hold any of these, and dropping them changes the record.
    fn quoted_and_escaped_text_keeps_its_parentheses_and_semicolons() {
        assert_eq!(
            lines("a TXT \"x (y); z\" \\( \\;\n"),
            vec![(false, "a TXT \"x (y); z\" \\( \\;".to_string())]
        );
    }

    #[test]
    /// An escaped space at the end is part of the last string, and a parenthesis ends the token
    /// before it.
    fn only_whitespace_between_tokens_is_dropped() {
        assert_eq!(
            lines("a  TXT\t\"b  c\" d\\   ; note\nb TXT e\\ \nc SOA ns host(1\n 2)\n"),
            [
                (false, "a TXT \"b  c\" d\\ ".to_string()),
                (false, "b TXT e\\ ".to_string()),
                (false, "c SOA ns host 1 2".to_string()),
            ]
        );
    }

    #[test]
    fn a_leading_bom_and_an_unclosed_group_do_not_lose_records() {
        let got = lines("\u{feff}www A 192.0.2.1\nlast TXT ( \"cut\"\n");
        let words: Vec<Vec<&str>> = got
            .iter()
            .map(|(_, line)| line.split_whitespace().collect())
            .collect();
        assert_eq!(
            words,
            [
                vec!["www", "A", "192.0.2.1"],
                vec!["last", "TXT", "\"cut\""]
            ]
        );
    }

    #[test]
    fn a_stray_closing_parenthesis_does_not_end_the_next_group() {
        let got = lines("a A 192.0.2.1 )\nb SOA ns host ( 1\n  2 )\n");
        let words: Vec<Vec<&str>> = got
            .iter()
            .map(|(_, line)| line.split_whitespace().collect())
            .collect();
        assert_eq!(
            words,
            [
                vec!["a", "A", "192.0.2.1"],
                vec!["b", "SOA", "ns", "host", "1", "2"]
            ]
        );
    }

    #[test]
    fn an_error_stops_the_walk() {
        let mut seen = 0;
        let result = for_each_logical_line("a\nb\nc\n", |_, _| {
            seen += 1;
            if seen == 2 {
                Err("stop")
            } else {
                Ok(())
            }
        });
        assert_eq!((result, seen), (Err("stop"), 2));
    }
}
