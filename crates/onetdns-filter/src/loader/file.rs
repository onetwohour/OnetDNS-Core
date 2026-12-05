//! Reading a list file: its size and line limits, and the digest of its rule lines that the
//! parsed-list store is keyed by.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use super::rule::is_rule_line;

const MAX_LOCAL_LIST_FILE: u64 = 128 * 1024 * 1024;
const MAX_LOCAL_LIST_LINE: u64 = 1024 * 1024;

fn list_too_large() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "Filter list exceeds the 128 MiB size limit",
    )
}

fn read_list_line(reader: &mut impl BufRead, line: &mut String) -> std::io::Result<usize> {
    let mut bounded = reader.take(MAX_LOCAL_LIST_LINE + 1);
    let read = bounded.read_line(line)?;
    if read as u64 > MAX_LOCAL_LIST_LINE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Filter rule line exceeds the 1 MiB size limit",
        ));
    }
    Ok(read)
}

/// With `digest`, also feeds it every line on the way.
pub(super) fn open_validated_list_file(
    path: &Path,
    mut digest: Option<&mut RulesDigest>,
) -> std::io::Result<File> {
    let mut file = File::open(path)?;
    {
        let mut reader = BufReader::new((&mut file).take(MAX_LOCAL_LIST_FILE + 1));
        let mut line = String::new();
        let mut total = 0u64;
        loop {
            line.clear();
            let read = read_list_line(&mut reader, &mut line)?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > MAX_LOCAL_LIST_FILE {
                return Err(list_too_large());
            }
            if let Some(digest) = digest.as_deref_mut() {
                digest.line(&line);
            }
        }
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

/// Identifies what parsing a list depends on: its trimmed rule lines in order, and whether they
/// are read as allow rules. Comments are left out, so a list that changed only its header keeps
/// its parsed form.
pub(super) struct RulesDigest(sha2::Sha256);

impl RulesDigest {
    pub(super) fn new(allow: bool) -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::new_with_prefix([u8::from(allow)]))
    }

    fn line(&mut self, line: &str) {
        use sha2::Digest;
        let line = line.trim();
        if is_rule_line(line) {
            self.0.update(line.as_bytes());
            self.0.update(b"\n");
        }
    }

    pub(super) fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        self.0.finalize().into()
    }
}

/// A failure partway makes the whole file an error; the caller applies none of its rules.
pub(super) fn parse_validated_list_file(
    file: File,
    mut on_line: impl FnMut(&str),
) -> std::io::Result<()> {
    let mut reader = BufReader::new(file.take(MAX_LOCAL_LIST_FILE + 1));
    let mut line = String::new();
    let mut total = 0u64;
    loop {
        line.clear();
        let read = read_list_line(&mut reader, &mut line)?;
        if read == 0 {
            return Ok(());
        }
        total = total.saturating_add(read as u64);
        if total > MAX_LOCAL_LIST_FILE {
            return Err(list_too_large());
        }
        on_line(&line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{
        load_parts, load_parts_with_subscriptions, SubscriptionRules, SubscriptionSource,
    };

    #[test]
    /// A half-applied file must not happen.
    fn invalid_utf8_file_is_rejected_before_any_rule_is_applied() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-filter-invalid-utf8-{}.list",
            std::process::id()
        ));
        std::fs::write(&path, b"||partial.example^\n\xff\n").unwrap();
        let result = load_parts(
            std::slice::from_ref(&path),
            &[] as &[std::path::PathBuf],
            &[],
            &[],
        );
        let _ = std::fs::remove_file(&path);

        assert!(result.is_err());
    }

    #[test]
    fn oversized_rule_line_is_rejected_before_any_rule_is_applied() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-filter-oversized-line-{}.list",
            std::process::id()
        ));
        let mut contents = b"||partial.example^\n".to_vec();
        contents.resize(contents.len() + MAX_LOCAL_LIST_LINE as usize + 1, b'a');
        std::fs::write(&path, contents).unwrap();
        let result = load_parts(
            std::slice::from_ref(&path),
            &[] as &[std::path::PathBuf],
            &[],
            &[],
        );
        let _ = std::fs::remove_file(&path);

        assert!(result.is_err());
    }

    #[test]
    /// Otherwise the filter would silently disappear.
    fn configured_filter_files_cannot_fail_open() {
        let missing = std::env::temp_dir().join(format!(
            "onetdns-filter-missing-{}-{}.list",
            std::process::id(),
            line!()
        ));
        let empty = &[] as &[std::path::PathBuf];

        assert!(load_parts(std::slice::from_ref(&missing), empty, &[], &[]).is_err());
        assert!(load_parts(empty, std::slice::from_ref(&missing), &[], &[]).is_err());
        assert!(load_parts_with_subscriptions(
            empty,
            empty,
            &[SubscriptionSource {
                name: "https://lists.example/missing.txt",
                rules: SubscriptionRules::File(&missing),
            }],
            &[],
            &[]
        )
        .is_err());
    }
}
