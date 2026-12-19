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
mod tests {
    use super::options;

    #[test]
    fn options_skip_names_they_do_not_know() {
        fn read(line: &str) -> Option<[Option<&str>; 2]> {
            options(line.split_whitespace(), ["hostname", "boot"])
        }
        assert_eq!(read(""), Some([None, None]));
        assert_eq!(read("hostname=tv"), Some([Some("tv"), None]));
        assert_eq!(
            read("later=1 boot=pxe.0 hostname=a=b"),
            Some([Some("a=b"), Some("pxe.0")])
        );
        assert_eq!(read("hostname="), Some([Some(""), None]));
        assert_eq!(read("later=1 later=2"), Some([None, None]));
        assert_eq!(read("tv"), None, "a value without a name");
        assert_eq!(read("hostname=a hostname=b"), None, "a name given twice");
        assert_eq!(options("x=1".split_whitespace(), []), Some([]));
        assert_eq!(options("x".split_whitespace(), []), None);
    }
}
