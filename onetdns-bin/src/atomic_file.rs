//! Rollback when a file, or one of several, fails to change, over the atomic writes in
//! `onetdns_core::fs`.

pub(crate) use onetdns_core::fs::{
    atomic_write, atomic_write_private, atomic_write_with, replace_file,
};

use onetdns_core::fs::{read_regular, replaced_before_error};
use zeroize::Zeroizing;

#[cfg(windows)]
pub(crate) use onetdns_core::fs::restrict_to_owner as harden_windows_secret_acl;

#[derive(Clone)]
/// A file as it was before a change, to put back if the change fails.
pub(crate) struct FileBackup {
    /// `None` when the file did not exist. Cleared on drop, since it may hold a private key.
    data: Option<Zeroizing<Vec<u8>>>,
    secret: bool,
}

impl FileBackup {
    pub(crate) fn capture(path: &std::path::Path, secret: bool) -> std::io::Result<Self> {
        match read_regular(path) {
            Ok(data) => Ok(Self {
                data: Some(Zeroizing::new(data)),
                secret,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self { data: None, secret }),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn restore(&self, path: &std::path::Path) -> std::io::Result<()> {
        match &self.data {
            Some(data) if self.secret => atomic_write_private(path, data),
            data => put_back(path, data.as_ref().map(|data| data.as_slice())),
        }
    }
}

/// Makes `path` hold `previous` again, or no file when it is `None`.
fn put_back(path: &std::path::Path, previous: Option<&[u8]>) -> std::io::Result<()> {
    match previous {
        Some(previous) => atomic_write(path, previous),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    }
}

/// Writes `bytes` to `path` over `previous`, what it holds now (`None` for no file). A write that
/// fails once the file was replaced puts `previous` back, so a failure leaves the file as it was,
/// and no restart or reload applies what the caller reported as not saved.
pub(crate) fn write_over(
    path: &std::path::Path,
    bytes: &[u8],
    previous: Option<&[u8]>,
) -> Result<(), String> {
    let Err(error) = atomic_write(path, bytes) else {
        return Ok(());
    };
    if !replaced_before_error(&error) {
        return Err(error.to_string());
    }
    Err(match put_back(path, previous) {
        Ok(()) => format!("{error}; the previous file was put back"),
        Err(put_back) => format!("{error}; putting the previous file back also failed: {put_back}"),
    })
}

#[derive(Clone)]
pub(crate) struct CertKeyBackup {
    cert: FileBackup,
    key: FileBackup,
}

/// Restores both files. Serving stops if only one of them is left changed.
pub(crate) fn rollback_cert_key(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    backup: &CertKeyBackup,
) -> std::io::Result<()> {
    let key_result = backup.key.restore(key_path);
    let cert_result = backup.cert.restore(cert_path);
    match (key_result, cert_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(key_err), Ok(())) => Err(key_err),
        (Ok(()), Err(cert_err)) => Err(cert_err),
        (Err(key_err), Err(cert_err)) => Err(std::io::Error::new(
            key_err.kind(),
            format!("Could not restore both the private key and the certificate file: key={key_err}; certificate={cert_err}"),
        )),
    }
}

/// Replaces the certificate and key together, restoring both if either write fails.
pub(crate) fn commit_cert_key(
    cert_path: &std::path::Path,
    cert_data: &[u8],
    key_path: &std::path::Path,
    key_data: &[u8],
) -> std::io::Result<CertKeyBackup> {
    if cert_path == key_path {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "The certificate and private key must be saved to different file paths",
        ));
    }
    let backup = CertKeyBackup {
        cert: FileBackup::capture(cert_path, false)?,
        key: FileBackup::capture(key_path, true)?,
    };
    if let Err(e) = atomic_write(cert_path, cert_data) {
        if let Err(rollback_err) = rollback_cert_key(cert_path, key_path, &backup) {
            return Err(std::io::Error::new(
                e.kind(),
                format!("Could not save the certificate file, and restoring the previous file also failed: save error={e}; restore error={rollback_err}"),
            ));
        }
        return Err(e);
    }
    if let Err(e) = atomic_write_private(key_path, key_data) {
        if let Err(rollback_err) = rollback_cert_key(cert_path, key_path, &backup) {
            return Err(std::io::Error::new(
                e.kind(),
                format!("Could not save the private key file, and restoring the previous file also failed: save error={e}; restore error={rollback_err}"),
            ));
        }
        return Err(e);
    }
    Ok(backup)
}

/// Changes the files of `changes` together: `change` runs on each in turn and leaves its file as it
/// was when it fails, and the files changed before it are then put back as they were. A file is put
/// back only while `kept` finds in it what its change wrote, so an edit made since stays and the
/// error names its file. Returns what each change returned.
pub(crate) fn change_together<C, T>(
    changes: &[C],
    path: impl Fn(&C) -> &std::path::Path,
    mut change: impl FnMut(&C) -> Result<T, String>,
    kept: impl Fn(&std::path::Path, &T) -> bool,
) -> Result<Vec<T>, String> {
    let mut changed = Vec::with_capacity(changes.len());
    let mut done = Vec::with_capacity(changes.len());
    for item in changes {
        let path = path(item);
        let backup = FileBackup::capture(path, false)
            .map_err(|e| format!("Could not read the file ({}): {e}", path.display()));
        match backup.and_then(|backup| Ok((backup, change(item)?))) {
            Ok((backup, value)) => {
                changed.push((path, backup));
                done.push(value);
            }
            Err(error) => {
                let (mut failed, mut edited) = (Vec::new(), Vec::new());
                for ((path, backup), value) in changed.iter().zip(&done).rev() {
                    if !kept(path, value) {
                        edited.push(path.display().to_string());
                    } else if let Err(e) = backup.restore(path) {
                        failed.push(format!("{}: {e}", path.display()));
                    }
                }
                let mut message = error;
                if !failed.is_empty() {
                    message = format!(
                        "{message}; putting back the files changed before it also failed: {}",
                        failed.join("; ")
                    );
                }
                if !edited.is_empty() {
                    message = format!(
                        "{message}; files edited since this save were left as they are: {}",
                        edited.join(", ")
                    );
                }
                return Err(message);
            }
        }
    }
    Ok(done)
}

/// Appends a failed rollback to a response message.
pub(crate) fn with_rollback_result(
    primary: String,
    operation: &str,
    result: Result<(), String>,
) -> String {
    match result {
        Ok(()) => primary,
        Err(rollback_error) => format!("{primary}; reverting to the previous configuration also failed: {operation}: {rollback_error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use std::path::PathBuf;

    #[test]
    /// A change that fails puts back the files changed before it, one created among them included,
    /// and leaves the file it failed on as it was.
    fn files_changed_together_are_put_back_when_a_later_one_fails() {
        let dir = ScratchDir::new();
        let files = ["kept", "created", "failed"].map(|name| dir.join(name));
        std::fs::write(&files[0], "before").unwrap();
        std::fs::write(&files[2], "before").unwrap();
        let result = change_together(
            &files,
            PathBuf::as_path,
            |path| {
                if *path == files[2] {
                    return Err("시험용 실패".to_string());
                }
                atomic_write(path, b"after").map_err(|e| e.to_string())
            },
            holds_after,
        );
        assert_eq!(result.unwrap_err(), "시험용 실패");
        assert_eq!(
            std::fs::read_to_string(&files[0]).unwrap(),
            "before",
            "뒤 파일이 실패했는데 앞서 바꾼 파일을 되돌리지 않았습니다"
        );
        assert!(
            !files[1].exists(),
            "없던 파일을 만든 변경은 그 파일을 지워 되돌려야 합니다"
        );
        assert_eq!(std::fs::read_to_string(&files[2]).unwrap(), "before");
    }

    /// Whether `path` still holds what the changes in these tests write.
    fn holds_after(path: &std::path::Path, _: &()) -> bool {
        std::fs::read(path).is_ok_and(|bytes| bytes == b"after")
    }

    #[test]
    fn a_file_edited_since_its_change_is_not_put_back() {
        let dir = ScratchDir::new();
        let files = ["edited", "failed"].map(|name| dir.join(name));
        for file in &files {
            std::fs::write(file, "before").unwrap();
        }
        let result = change_together(
            &files,
            PathBuf::as_path,
            |path| {
                if *path == files[1] {
                    std::fs::write(&files[0], "edited").unwrap();
                    return Err("시험용 실패".to_string());
                }
                atomic_write(path, b"after").map_err(|e| e.to_string())
            },
            holds_after,
        );
        assert!(
            result
                .unwrap_err()
                .contains(&files[0].display().to_string()),
            "되돌리지 않은 파일을 오류에 적지 않았습니다"
        );
        assert_eq!(
            std::fs::read_to_string(&files[0]).unwrap(),
            "edited",
            "저장한 뒤 밖에서 고친 파일을 되돌려 그 편집을 지웠습니다"
        );
    }
}
