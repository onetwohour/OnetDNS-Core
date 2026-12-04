//! Rollback when one of several files fails to change, over the atomic writes in
//! `onetdns_core::fs`.

pub(crate) use onetdns_core::fs::{
    atomic_write, atomic_write_private, atomic_write_with, replace_file, replaced_before_error,
};

use onetdns_core::fs::read_bytes_limited;

use crate::LOCAL_CA_MAX_BYTES;

#[cfg(windows)]
pub(crate) use onetdns_core::fs::restrict_to_owner as harden_windows_secret_acl;

/// A file several threads replace whole, each with contents decided under a lock that orders
/// them. A write that reaches the file after newer contents is skipped, so the file never goes
/// back.
pub(crate) struct OrderedFile {
    path: std::path::PathBuf,
    staged: std::sync::atomic::AtomicU64,
    written: std::sync::Mutex<u64>,
}

impl OrderedFile {
    pub(crate) fn new(path: std::path::PathBuf) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            path,
            staged: std::sync::atomic::AtomicU64::new(0),
            written: std::sync::Mutex::new(0),
        })
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Call it under the lock that decided `contents`, so the order of calls is the order of
    /// the states.
    pub(crate) fn stage(self: &std::sync::Arc<Self>, contents: String) -> StagedWrite {
        let seq = self
            .staged
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        StagedWrite {
            file: self.clone(),
            seq,
            contents,
        }
    }
}

pub(crate) struct StagedWrite {
    file: std::sync::Arc<OrderedFile>,
    seq: u64,
    contents: String,
}

impl StagedWrite {
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.file.path
    }

    /// Ok once these contents or newer ones are on disk.
    pub(crate) fn write(&self) -> std::io::Result<()> {
        use onetdns_core::MutexExt;
        let mut written = self.file.written.lock_recover();
        if *written >= self.seq {
            return Ok(());
        }
        atomic_write(&self.file.path, self.contents.as_bytes())?;
        *written = self.seq;
        Ok(())
    }
}

#[derive(Clone)]
/// A file as it was before a change, to put back if the change fails.
pub(crate) struct FileBackup {
    /// `None` when the file did not exist.
    data: Option<Vec<u8>>,
    secret: bool,
}

impl FileBackup {
    pub(crate) fn capture(path: &std::path::Path, secret: bool) -> std::io::Result<Self> {
        match read_bytes_limited(path, LOCAL_CA_MAX_BYTES) {
            Ok(data) => Ok(Self {
                data: Some(data),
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
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
        }
    }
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
