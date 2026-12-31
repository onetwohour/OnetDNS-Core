pub(crate) use onetdns_core::fs::{
    atomic_write, atomic_write_private, atomic_write_with, replace_file,
};

use onetdns_control::ChangeError;
use onetdns_core::fs::{read_regular, sync_folders, Staged};
use zeroize::Zeroizing;

#[cfg(windows)]
pub(crate) use onetdns_core::fs::restrict_to_owner as harden_windows_secret_acl;

#[derive(Clone)]
pub(crate) struct FileBackup {
    /// Cleared on drop, since it may hold a private key.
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
            Some(data) => atomic_write(path, data),
            None => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    }
}

#[derive(Clone)]
pub(crate) struct CertKeyBackup {
    cert: FileBackup,
    key: FileBackup,
}

/// Serving stops if only one of the two is left changed.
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

pub(crate) fn change_together<C, T>(
    changes: &[C],
    mut stage: impl FnMut(&C) -> Result<(Staged, T), ChangeError>,
    may_replace: impl Fn(&C) -> Result<(), ChangeError>,
    kept: impl Fn(&std::path::Path, &T) -> bool,
) -> Result<Vec<T>, ChangeError> {
    let staged: Vec<(Staged, T)> = changes.iter().map(&mut stage).collect::<Result<_, _>>()?;
    for (file, _) in &staged {
        file.flush().map_err(|e| failed_at(file.path(), &e))?;
    }
    let mut replaced = Vec::with_capacity(changes.len());
    let mut values = Vec::with_capacity(changes.len());
    for (change, (file, value)) in changes.iter().zip(staged) {
        let path = file.path().to_owned();
        let held = may_replace(change).and_then(|()| file.swap().map_err(|e| failed_at(&path, &e)));
        match held {
            Ok(held) => {
                replaced.push(held);
                values.push(value);
            }
            Err(error) => return Err(put_all_back(error, replaced, &values, kept)),
        }
    }
    match sync_folders(replaced.iter().map(Staged::path)) {
        Ok(()) => Ok(values),
        Err(error) => {
            let error = ChangeError::Failed(error.to_string());
            Err(put_all_back(error, replaced, &values, kept))
        }
    }
}

pub(crate) fn failed_at(path: &std::path::Path, error: &std::io::Error) -> ChangeError {
    ChangeError::Failed(format!("{}: {error}", path.display()))
}

fn put_all_back<T>(
    error: ChangeError,
    replaced: Vec<Staged>,
    values: &[T],
    kept: impl Fn(&std::path::Path, &T) -> bool,
) -> ChangeError {
    if replaced.is_empty() {
        return error;
    }
    let (mut failed, mut edited, mut restored) = (Vec::new(), Vec::new(), Vec::new());
    for (held, value) in replaced.into_iter().zip(values).rev() {
        let path = held.path().to_owned();
        if !kept(&path, value) {
            edited.push(path.display().to_string());
        } else if let Err(error) = held.put() {
            failed.push(format!("{}: {error}", path.display()));
        } else {
            restored.push(path);
        }
    }
    if let Err(error) = sync_folders(restored.iter().map(|path| path.as_path())) {
        failed.push(error.to_string());
    }
    let mut message = error.to_string();
    if failed.is_empty() && edited.is_empty() {
        message.push_str("; what was there before was put back");
    }
    for (what, files) in [
        ("putting back what was there before also failed", failed),
        ("files edited since this save were left as they are", edited),
    ] {
        if !files.is_empty() {
            message = format!("{message}; {what}: {}", files.join("; "));
        }
    }
    ChangeError::Failed(message)
}

#[cfg(test)]
#[path = "../tests/unit/atomic_file.rs"]
mod tests;
