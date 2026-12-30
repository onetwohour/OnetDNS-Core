//! Lines of text state files: fixed values, then `name=value` options. A reader skips options it
//! does not know, so a release adds options without changing the file's header.

/// Reads the options after a line's fixed values into the slots of `names`, skipping names not in
/// it. None for a token that is not an option and for a name in `names` given twice.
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
