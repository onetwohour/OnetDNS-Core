/// All but VIRTUAL generated columns, which rows do not hold.
pub(super) fn stored_columns(sql: &str) -> Vec<String> {
    let mut tokens = Tokens(sql);
    let mut columns = Vec::new();
    if !tokens.any(|token| matches!(token, Token::Open)) {
        return columns;
    }
    loop {
        let name = match tokens.next() {
            Some(Token::Word(word)) if !starts_constraint(word) => word.to_string(),
            Some(Token::Quoted(name)) => name,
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

fn column_rest(tokens: &mut Tokens<'_>) -> (bool, bool) {
    let mut computed = false;
    let mut depth = 0usize;
    for token in tokens {
        match token {
            Token::Open => depth += 1,
            Token::Close if depth == 0 => return (computed, true),
            Token::Close => depth -= 1,
            Token::Comma if depth == 0 => return (computed, false),
            Token::Word(word) if depth == 0 && word.eq_ignore_ascii_case("AS") => computed = true,
            Token::Word(word) if depth == 0 && word.eq_ignore_ascii_case("STORED") => {
                computed = false;
            }
            _ => {}
        }
    }
    (computed, true)
}

/// Unquoted, SQLite takes none of these as a column name.
fn starts_constraint(word: &str) -> bool {
    ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"]
        .iter()
        .any(|keyword| word.eq_ignore_ascii_case(keyword))
}

enum Token<'a> {
    Word(&'a str),
    Quoted(String),
    Open,
    Close,
    Comma,
    Other,
}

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

    /// `close` stands for itself when doubled, except a bracket.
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
#[path = "../../tests/unit/sqlite/columns.rs"]
mod tests;
