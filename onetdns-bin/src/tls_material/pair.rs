use onetdns_core::fs::{atomic_write, atomic_write_private, read_regular};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct FileBackup {
    /// Cleared on drop, since it may hold a private key.
    data: Option<Zeroizing<Vec<u8>>>,
    secret: bool,
}

impl FileBackup {
    pub(super) fn capture(path: &std::path::Path, secret: bool) -> std::io::Result<Self> {
        match read_regular(path) {
            Ok(data) => Ok(Self {
                data: Some(Zeroizing::new(data)),
                secret,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self { data: None, secret }),
            Err(e) => Err(e),
        }
    }

    pub(super) fn restore(&self, path: &std::path::Path) -> std::io::Result<()> {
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
pub(super) struct CertKeyBackup {
    cert: FileBackup,
    key: FileBackup,
}

/// Serving stops if only one of the two is left changed.
pub(super) fn rollback_cert_key(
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

pub(super) fn commit_cert_key(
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
