//! Unknown options are skipped, so a release can add some.

pub fn options<'a, const N: usize>(
    tokens: impl Iterator<Item = &'a str>,
    names: [&str; N],
) -> Option<[Option<&'a str>; N]> {
    let mut values = [None; N];
    for token in tokens {
        let (name, value) = token.split_once('=')?;
        if let Some(slot) = names.iter().position(|known| *known == name) {
            if values[slot].replace(value).is_some() {
                return None;
            }
        }
    }
    Some(values)
}

#[cfg(test)]
#[path = "../tests/unit/state_line.rs"]
mod tests;
