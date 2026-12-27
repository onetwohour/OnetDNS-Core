//! Which values a table row holds, in order, from the CREATE TABLE statement SQLite keeps.

/// The columns of the table `sql` creates that its rows hold a value for, in their order: all but
/// the generated ones that are VIRTUAL. Empty when `sql` lists no columns.
pub(super) fn stored_columns(sql: &str) -> Vec<String> {
    let mut tokens = Tokens(sql);
    let mut columns = Vec::new();
    // A quoted table name may hold a parenthesis of its own.
    if !tokens.any(|token| matches!(token, Token::Open)) {
        return columns;
    }
    loop {
        let name = match tokens.next() {
            Some(Token::Word(word)) if !starts_constraint(word) => word.to_string(),
            Some(Token::Quoted(name)) => name,
            // Only constraints follow the first one.
            _ => return columns,
        };
        let (computed, last) = column_rest(&mut tokens);
        if !computed {
            columns.push(name);
        }
        if last {
            return columns;
        }
    }
}

/// Reads what follows a column's name: whether its value is computed at each read instead of kept,
/// and whether it was the last column.
fn column_rest(tokens: &mut Tokens<'_>) -> (bool, bool) {
    let mut computed = false;
    let mut depth = 0usize;
    for token in tokens {
        match token {
            Token::Open => depth += 1,
            Token::Close if depth == 0 => return (computed, true),
            Token::Close => depth -= 1,
            Token::Comma if depth == 0 => return (computed, false),
            // `AS (expression)`, with STORED after it when the value is kept.
            Token::Word(word) if depth == 0 && word.eq_ignore_ascii_case("AS") => computed = true,
            Token::Word(word) if depth == 0 && word.eq_ignore_ascii_case("STORED") => {
                computed = false;
            }
            _ => {}
        }
    }
    (computed, true)
}

/// SQLite takes none of these words as a column name unless it is quoted.
fn starts_constraint(word: &str) -> bool {
    ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"]
        .iter()
        .any(|keyword| word.eq_ignore_ascii_case(keyword))
}

enum Token<'a> {
    /// A name, keyword or number.
    Word(&'a str),
    /// A quoted name or a string, without the quotes.
    Quoted(String),
    Open,
    Close,
    Comma,
    Other,
}

/// The tokens of the SQL text that is left, without blanks and comments.
struct Tokens<'a>(&'a str);

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        self.skip_blanks();
        let first = self.0.chars().next()?;
        Some(match first {
            '"' | '\'' | '`' => Token::Quoted(self.quoted(first)),
            '[' => Token::Quoted(self.quoted(']')),
            _ if in_word(first) => {
                let end = self.0.find(|c| !in_word(c)).unwrap_or(self.0.len());
                let (word, rest) = self.0.split_at(end);
                self.0 = rest;
                Token::Word(word)
            }
            _ => {
                self.0 = &self.0[first.len_utf8()..];
                match first {
                    '(' => Token::Open,
                    ')' => Token::Close,
                    ',' => Token::Comma,
                    _ => Token::Other,
                }
            }
        })
    }
}

impl Tokens<'_> {
    fn skip_blanks(&mut self) {
        loop {
            self.0 = self.0.trim_start_matches(|c: char| c.is_ascii_whitespace());
            let (comment, end) = if let Some(comment) = self.0.strip_prefix("--") {
                (comment, "\n")
            } else if let Some(comment) = self.0.strip_prefix("/*") {
                (comment, "*/")
            } else {
                return;
            };
            self.0 = comment.split_once(end).map_or("", |(_, rest)| rest);
        }
    }

    /// The text up to `close`, which stands for itself when doubled. A bracket cannot be.
    fn quoted(&mut self, close: char) -> String {
        let mut text = String::new();
        self.0 = &self.0[1..];
        while let Some((part, rest)) = self.0.split_once(close) {
            text.push_str(part);
            match rest.strip_prefix(close).filter(|_| close != ']') {
                Some(rest) => {
                    text.push(close);
                    self.0 = rest;
                }
                None => {
                    self.0 = rest;
                    return text;
                }
            }
        }
        text.push_str(self.0);
        self.0 = "";
        text
    }
}

/// SQLite takes every character outside ASCII as part of a name.
fn in_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$' || !c.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A column counted twice or left out would give the zone text of another column, or none.
    fn each_stored_column_counts_once() {
        for (sql, want) in [
            (
                "CREATE TABLE zones (origin TEXT, zone TEXT)",
                &["origin", "zone"][..],
            ),
            (
                "CREATE TABLE t (\"id\" INTEGER PRIMARY KEY, [origin] TEXT, `zone` TEXT, PRIMARY KEY(id))",
                &["id", "origin", "zone"],
            ),
            (
                "CREATE TABLE t(origin TEXT, cost DECIMAL(10,2) DEFAULT (1+(2)), zone TEXT)",
                &["origin", "cost", "zone"],
            ),
            (
                "CREATE TABLE \"a(b\" (\"a \"\"b\"\", (c\" TEXT DEFAULT 'it''s, (', [x,y] TEXT, zone)",
                &["a \"b\", (c", "x,y", "zone"],
            ),
            (
                "CREATE TABLE t (origin TEXT, -- the name, as in DNS (no dot)\n /* , old ( */ zone TEXT)",
                &["origin", "zone"],
            ),
            (
                "CREATE TABLE t (v GENERATED ALWAYS AS (upper(origin)) VIRTUAL, w TEXT AS ('x') NOT NULL, \
                 s TEXT AS (1) STORED, origin, zone)",
                &["s", "origin", "zone"],
            ),
            (
                "CREATE TABLE t (origin, \"check\", zone, CHECK (zone <> ''), CONSTRAINT one UNIQUE (origin))",
                &["origin", "check", "zone"],
            ),
            ("CREATE TABLE t (영역, zone)", &["영역", "zone"]),
            ("CREATE TABLE t", &[]),
            ("", &[]),
            ("CREATE TABLE t (origin, \"zone", &["origin", "zone"]),
        ] {
            assert_eq!(stored_columns(sql), want, "{sql}");
        }
    }
}
