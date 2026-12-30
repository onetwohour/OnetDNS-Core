//! The install path and the update files beside it. Every file the swap uses lives in the install
//! path's directory, since only a rename within one file system is atomic. The file names are part
//! of the update contract.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::record::Record;

/// Set by the Linux supervisor for its child, so a process that receives it is a supervised child:
/// the parent handles the update record and the trial, and the child does not. After a swap the
/// child's current_exe ends in " (deleted)", so it uses the path the parent chose at start.
///
/// Empty when the parent could not determine the install path, which still marks the process as a
/// child.
pub(crate) const INSTALL_PATH_ENV: &str = "ONETDNS_SUPERVISOR_INSTALL_PATH";
/// A normal record is a few hundred bytes.
const MAX_RECORD_BYTES: u64 = 4096;
const LOCK_RETRY: Duration = Duration::from_millis(50);
#[cfg(windows)]
const ERROR_SHARING_VIOLATION: i32 = 32;
#[cfg(windows)]
const RENAME_PATIENCE: Duration = Duration::from_secs(5);

static LOCATED: OnceLock<Located> = OnceLock::new();

struct Located {
    /// Err says why it could not be determined.
    install: Result<Install, String>,
    supervised: bool,
}

/// Called by main before any other thread starts. current_exe answers differently once the running
/// file is replaced, so the path is fixed once at start; clearing the environment variable also
/// needs no other threads running.
pub(crate) fn init() {
    LOCATED.get_or_init(locate);
}

pub(crate) fn current() -> Result<&'static Install, String> {
    LOCATED
        .get_or_init(locate)
        .install
        .as_ref()
        .map_err(Clone::clone)
}

/// A child does not handle the update record.
pub(crate) fn supervised_child() -> bool {
    LOCATED.get_or_init(locate).supervised
}

fn locate() -> Located {
    if let Some(path) = std::env::var_os(INSTALL_PATH_ENV) {
        std::env::remove_var(INSTALL_PATH_ENV);
        let install = if path.is_empty() {
            Err("The supervisor could not find the path of the executable".to_string())
        } else {
            Install::at(PathBuf::from(path))
        };
        return Located {
            install,
            supervised: true,
        };
    }
    let install = std::env::current_exe()
        .map_err(|error| format!("Could not find the path of the running executable: {error}"))
        .and_then(Install::at);
    Located {
        install,
        supervised: false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Install {
    path: PathBuf,
    dir: PathBuf,
    /// Prefix of the sibling names; on Windows, the name without .exe.
    stem: OsString,
    /// Appended back to executable siblings: .exe on Windows, empty elsewhere.
    extension: OsString,
}

/// `windows`: use Windows naming, where a file must end in .exe to run.
fn split_name(name: &OsStr, windows: bool) -> (OsString, OsString) {
    if windows {
        let text = name.to_string_lossy();
        if text.len() > 4 && text.is_char_boundary(text.len() - 4) {
            let (stem, extension) = text.split_at(text.len() - 4);
            if extension.eq_ignore_ascii_case(".exe") {
                return (OsString::from(stem), OsString::from(extension));
            }
        }
    }
    (name.to_os_string(), OsString::new())
}

impl Install {
    /// Refuses a Linux path ending in " (deleted)", which points at an executable already swapped
    /// out.
    pub(crate) fn at(path: PathBuf) -> Result<Self, String> {
        if cfg!(target_os = "linux") && path.to_string_lossy().ends_with(" (deleted)") {
            return Err(
                "The running executable was replaced or removed after it started; restart OnetDNS to update it"
                    .to_string(),
            );
        }
        let name = path
            .file_name()
            .ok_or_else(|| format!("The executable path has no file name: {}", path.display()))?;
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .ok_or_else(|| format!("The executable path has no directory: {}", path.display()))?
            .to_path_buf();
        let (stem, extension) = split_name(name, cfg!(windows));
        Ok(Self {
            path,
            dir,
            stem,
            extension,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// `executable` appends the extension back.
    fn sibling(&self, suffix: &str, executable: bool) -> PathBuf {
        let mut name = self.stem.clone();
        name.push(".");
        name.push(suffix);
        if executable {
            name.push(&self.extension);
        }
        self.dir.join(name)
    }

    /// The downloaded new executable, awaiting its checks.
    pub(crate) fn staged(&self) -> PathBuf {
        self.sibling("new", true)
    }

    /// For rollback.
    pub(crate) fn previous(&self) -> PathBuf {
        self.sibling("previous", true)
    }

    /// Where a Windows rollback moves the running, failed executable.
    pub(crate) fn failed(&self) -> PathBuf {
        self.sibling("failed", true)
    }

    /// Where a Windows swap moves a .previous that a process still runs, such as a supervisor that
    /// stays the version it started as.
    pub(crate) fn retired(&self) -> PathBuf {
        self.sibling("retired", true)
    }

    pub(crate) fn record_path(&self) -> PathBuf {
        self.sibling("update", false)
    }

    /// Serializes applying and record handling.
    fn lock_path(&self) -> PathBuf {
        self.sibling("update.lock", false)
    }

    /// Without them, startup has nothing to handle.
    pub(crate) fn has_update_files(&self) -> bool {
        [
            self.record_path(),
            self.staged(),
            self.failed(),
            self.retired(),
        ]
        .iter()
        .any(|path| path.exists())
    }

    /// Waits up to `wait` while another process holds it. The lock file is really created, so
    /// failing to create it means this process cannot write the install directory. The OS releases
    /// the lock when the process dies.
    pub(crate) fn lock(&self, wait: Duration) -> Result<UpdateLock, LockError> {
        let path = self.lock_path();
        let deadline = Instant::now() + wait;
        loop {
            match onetdns_core::lock::FileLock::try_new(&path) {
                Ok(Some(lock)) => return Ok(UpdateLock { _lock: lock }),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(LOCK_RETRY),
                Ok(None) => return Err(LockError::Busy),
                Err(error) if is_denied(&error) => return Err(LockError::Denied(error)),
                Err(error) => return Err(LockError::Io(error)),
            }
        }
    }

    /// None when absent. Oversized or non-UTF-8 text reads as empty, which is handled as a stale
    /// record.
    pub(crate) fn read_record(&self) -> io::Result<Option<String>> {
        match onetdns_core::fs::read_bytes_limited(&self.record_path(), MAX_RECORD_BYTES) {
            Ok(bytes) => Ok(Some(String::from_utf8(bytes).unwrap_or_default())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::FileTooLarge => Ok(Some(String::new())),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn write_record(&self, _lock: &UpdateLock, record: &Record) -> io::Result<()> {
        crate::atomic_file::atomic_write(&self.record_path(), record.encode().as_bytes())
    }

    /// Succeeds when already absent.
    pub(crate) fn remove_record(&self, _lock: &UpdateLock) -> io::Result<()> {
        remove_if_present(&self.record_path())
    }

    /// After privileges drop, the install directory may not allow new files, so a trial commit
    /// overwrites through a handle opened in advance.
    pub(crate) fn open_record_for_update(&self, _lock: &UpdateLock) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.record_path())
    }

    /// Only call it while no apply is in progress.
    pub(crate) fn remove_leftovers(&self, _lock: &UpdateLock) {
        for path in [self.staged(), self.failed(), self.retired()] {
            if let Err(error) = remove_if_present(&path) {
                onetdns_core::warn!(event = "update.leftover_remove_failed", path = %path.display(), %error, "Could not remove a file left by an earlier update; it is removed at a later start");
            }
        }
    }

    /// Writes the new executable to .new with the previous executable's owner, group, and mode
    /// bits. Refuses when that is not possible, or when the previous file has setuid, setgid, or
    /// file capabilities, since an update cannot reproduce such install steps. On Windows the file
    /// takes the directory's inherited ACL.
    ///
    /// Leaves no .new that does not read back as `sha256`.
    pub(crate) fn stage(
        &self,
        lock: &UpdateLock,
        mut executable: impl Read,
        sha256: &[u8; 32],
    ) -> Result<(), String> {
        let staged = self.staged();
        let attributes = InstalledAttributes::read(&self.path)?;
        remove_if_present(&staged).map_err(|error| {
            format!(
                "Could not remove the earlier staged file {}: {error}",
                staged.display()
            )
        })?;
        let written = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&staged)?;
            io::copy(&mut executable, &mut file)?;
            attributes.apply(&file)?;
            file.sync_all()
        })();
        let checked = match written.and_then(|()| sha256_file(&staged)) {
            Ok(found) if found == *sha256 => return Ok(()),
            Ok(_) => "it does not match the SHA-256 in the update manifest".to_string(),
            Err(error) => error.to_string(),
        };
        self.discard_staged(lock);
        Err(format!(
            "Could not write the new executable to {}: {checked}",
            staged.display()
        ))
    }

    /// Running processes keep the old image. Unix hard-links the install path to .previous and
    /// renames .new over it, so the install path is never missing. Windows cannot delete a running
    /// file but can rename it, so it renames twice; the install path is missing in between, so a
    /// failed second rename undoes the first. The earlier .previous waits as .retired until .new is
    /// in place, and a failed swap puts it back, so the record it pairs with stays usable.
    pub(crate) fn swap(&self, _lock: &UpdateLock) -> io::Result<()> {
        let (previous, retired) = (self.previous(), self.retired());
        let kept = match remove_if_present(&retired) {
            Ok(()) => match rename(&previous, &retired) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                renamed => renamed.map(|()| true)?,
            },
            // A .retired still running on Windows holds the name.
            Err(_) => {
                remove_if_present(&previous)?;
                false
            }
        };
        let put_back = |error: io::Error| {
            let undone = if kept {
                rename(&retired, &previous)
            } else {
                remove_if_present(&previous)
            };
            match undone {
                Ok(()) => error,
                Err(undo) => io::Error::new(
                    error.kind(),
                    format!(
                        "{error}; putting {} back also failed ({undo})",
                        previous.display()
                    ),
                ),
            }
        };
        #[cfg(unix)]
        {
            std::fs::hard_link(&self.path, &previous).map_err(put_back)?;
            rename(&self.staged(), &self.path).map_err(put_back)?;
            sync_dir(&self.dir);
        }
        #[cfg(not(unix))]
        {
            rename(&self.path, &previous).map_err(put_back)?;
            if let Err(error) = rename(&self.staged(), &self.path) {
                return Err(match rename(&previous, &self.path) {
                    Ok(()) => put_back(error),
                    Err(restore) => io::Error::new(
                        restore.kind(),
                        format!(
                            "{error}; restoring {} also failed ({restore}), so rename it back by hand",
                            self.path.display()
                        ),
                    ),
                });
            }
        }
        if kept {
            // One still running on Windows is removed at a later start.
            let _ = remove_if_present(&retired);
        }
        Ok(())
    }

    /// Skipped when .previous is missing or its hash is not `from_sha256`. Windows moves the
    /// running install file to .failed, then .previous to the install path.
    pub(crate) fn restore_previous(
        &self,
        _lock: &UpdateLock,
        from_sha256: &[u8; 32],
    ) -> Result<(), String> {
        let previous = self.previous();
        let found = sha256_file(&previous).map_err(|error| {
            format!(
                "Cannot revert because the previous executable {} could not be read: {error}",
                previous.display()
            )
        })?;
        if found != *from_sha256 {
            return Err(format!(
                "Cannot revert because {} is not the executable that was replaced",
                previous.display()
            ));
        }
        let moved = (|| -> io::Result<()> {
            #[cfg(unix)]
            {
                rename(&previous, &self.path)?;
                sync_dir(&self.dir);
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let failed = self.failed();
                remove_if_present(&failed)?;
                rename(&self.path, &failed)?;
                if let Err(error) = rename(&previous, &self.path) {
                    if let Err(restore) = rename(&failed, &self.path) {
                        return Err(io::Error::new(
                            restore.kind(),
                            format!(
                                "{error}; restoring {} also failed ({restore}), so rename it back by hand",
                                self.path.display()
                            ),
                        ));
                    }
                    return Err(error);
                }
                Ok(())
            }
        })();
        moved.map_err(|error| {
            format!(
                "Could not move {} back to {}: {error}",
                previous.display(),
                self.path.display()
            )
        })
    }

    /// The first step of an operator-requested rollback: .new becomes a twin of .previous, a hard
    /// link on Unix, whose swap links anyway, and a copy on Windows, whose swap only renames.
    /// .previous stays until the swap replaces it, so a process that stops before then loses no
    /// version.
    pub(crate) fn stage_previous(&self, _lock: &UpdateLock) -> io::Result<()> {
        let staged = self.staged();
        remove_if_present(&staged)?;
        #[cfg(unix)]
        {
            std::fs::hard_link(self.previous(), staged)
        }
        #[cfg(not(unix))]
        {
            std::fs::copy(self.previous(), staged).map(drop)
        }
    }

    /// After a failed rollback: .new goes back to .previous if the swap got as far as removing it,
    /// and is removed otherwise.
    pub(crate) fn unstage_previous(&self, lock: &UpdateLock) {
        let previous = self.previous();
        if previous.exists() {
            self.discard_staged(lock);
        } else if let Err(error) = rename(&self.staged(), &previous) {
            onetdns_core::error!(event = "update.rollback_restore_failed", path = %previous.display(), %error, "Could not move the previous executable back after a failed rollback; it is left as the staged executable");
        }
    }

    pub(crate) fn discard_staged(&self, _lock: &UpdateLock) {
        let staged = self.staged();
        if let Err(error) = remove_if_present(&staged) {
            onetdns_core::warn!(event = "update.staged_remove_failed", path = %staged.display(), %error, "Could not remove the staged executable; it is removed at the next start");
        }
    }
}

/// Released on drop.
pub(crate) struct UpdateLock {
    _lock: onetdns_core::lock::FileLock,
}

#[derive(Debug)]
pub(crate) enum LockError {
    /// Another process is applying or trialing an update.
    Busy,
    /// This process cannot write the install directory.
    Denied(io::Error),
    Io(io::Error),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Busy => f.write_str("Another update is being applied or tried out"),
            LockError::Denied(error) => write!(
                f,
                "This process cannot write to the directory of the executable ({error}); run OnetDNS --cli update as an administrator instead"
            ),
            LockError::Io(error) => write!(f, "Could not open the update lock: {error}"),
        }
    }
}

fn is_denied(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// Windows refuses to rename a file another process holds open without delete sharing, as a virus
/// scanner does for a moment after an executable is written or started.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let deadline = Instant::now() + RENAME_PATIENCE;
        loop {
            match std::fs::rename(from, to) {
                Err(error)
                    if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(LOCK_RETRY)
                }
                renamed => return renamed,
            }
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(unix)]
/// So a rename survives a power loss. The rename stands either way, so a failure only warns.
fn sync_dir(dir: &Path) {
    if let Err(error) = File::open(dir).and_then(|file| file.sync_all()) {
        onetdns_core::warn!(event = "update.dir_sync_failed", path = %dir.display(), %error, "Could not flush the install directory; a power loss now may undo the last rename in it");
    }
}

pub(crate) fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};

    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

/// Writes through the handle opened before privileges dropped. A power loss mid-write breaks the
/// record, but the next start removes a broken record as stale, so it never disagrees with the
/// executables.
pub(crate) fn overwrite(file: &mut File, text: &str) -> io::Result<()> {
    file.rewind()?;
    file.write_all(text.as_bytes())?;
    file.set_len(text.len() as u64)?;
    file.sync_all()
}

/// Carried from the previous executable to the new one.
struct InstalledAttributes {
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    #[cfg(unix)]
    mode: u32,
}

impl InstalledAttributes {
    /// Refuses attributes an update cannot reproduce.
    fn read(path: &Path) -> Result<Self, String> {
        let metadata = std::fs::metadata(path).map_err(|error| {
            format!(
                "Could not read the installed executable {}: {error}",
                path.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o6000 != 0 {
                return Err(format!(
                    "{} has the setuid or setgid bit, which an update cannot reproduce; replace it by hand",
                    path.display()
                ));
            }
            #[cfg(target_os = "linux")]
            if has_file_capabilities(path)? {
                return Err(format!(
                    "{} has file capabilities, which an update cannot reproduce; replace it by hand",
                    path.display()
                ));
            }
            Ok(Self {
                uid: metadata.uid(),
                gid: metadata.gid(),
                mode: metadata.mode() & 0o777,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Ok(Self {})
        }
    }

    /// Fails when the owner cannot be set.
    fn apply(&self, file: &File) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::io::AsRawFd;
            if unsafe { libc::fchown(file.as_raw_fd(), self.uid, self.gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
            file.set_permissions(std::fs::Permissions::from_mode(self.mode))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn has_file_capabilities(path: &Path) -> Result<bool, String> {
    use std::os::unix::ffi::OsStrExt;

    let raw = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| "The executable path contains a NUL character".to_string())?;
    let size = unsafe {
        libc::getxattr(
            raw.as_ptr(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size >= 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENODATA) | Some(libc::ENOTSUP) => Ok(false),
        _ => Err(format!(
            "Could not read the file capabilities of {}: {error}",
            path.display()
        )),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/update/install.rs"]
mod tests;
