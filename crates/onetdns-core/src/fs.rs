//! Creates files whose access is settled at creation: private files for secrets, query logs and
//! dnstap output, and replacements that keep the ACL of the file they replace. Replaces files
//! whole, so a crash never leaves one half-written. Reads files only up to a size cap, or whole
//! when the operator chose the file.
//!
//! On Windows the ACL goes into the `CreateFileW` call itself. A file restricted after it is
//! created can be opened by another account in between, and that handle keeps reading whatever
//! is written later.

mod stamp;
#[cfg(windows)]
mod windows;

pub use stamp::FileStamp;

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::memory::{Paid, Share};

/// How [`open_private`] opens a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateOpen {
    /// Create a file that must not exist yet, for writing.
    CreateNew,
    /// Append, creating the file when it is missing. An existing file keeps its access rules.
    Append,
}

/// Opens a file that only its owner can read if this call creates it.
///
/// Unix uses mode 0600 and does not follow a symlink. Windows gives the file a protected ACL
/// for the owner, the running account, SYSTEM and Administrators.
pub fn open_private(path: &Path, how: PrivateOpen) -> io::Result<File> {
    #[cfg(windows)]
    {
        windows::create(path, how, Some(&windows::Descriptor::private(path, None)?))
    }
    #[cfg(not(windows))]
    {
        let mut options = std::fs::OpenOptions::new();
        match how {
            PrivateOpen::CreateNew => options.write(true).create_new(true),
            PrivateOpen::Append => options.append(true).create(true),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path)
    }
}

/// Copies `contents` to a file in `folder` for this process alone, gone once it is closed, however
/// that comes about. The file is left at its start.
pub fn unnamed_copy(folder: &Path, mut contents: impl Read) -> io::Result<File> {
    let mut file = create_unnamed(folder)?;
    io::copy(&mut contents, &mut file)?;
    file.rewind()?;
    Ok(file)
}

fn create_unnamed(folder: &Path) -> io::Result<File> {
    let path = replacement_path(&folder.join("unnamed"))?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

        options
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .attributes(FILE_ATTRIBUTE_TEMPORARY)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path)?;
        std::fs::remove_file(&path)?;
        Ok(file)
    }
}

/// Creates a private file to rename over `target`. On Windows, whoever could use `target` keeps
/// access even when another account writes the replacement.
pub fn create_private_replacing(path: &Path, target: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        let descriptor = windows::Descriptor::private(path, Some(target))?;
        windows::create(path, PrivateOpen::CreateNew, Some(&descriptor))
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        open_private(path, PrivateOpen::CreateNew)
    }
}

/// Creates `path` for writing with the ACL of `template`, so that renaming it over `template`
/// keeps who can read the file. Without this the replacement gets the folder's inherited ACL.
/// When `template` does not exist the new file inherits from the folder as usual.
#[cfg(windows)]
pub fn create_new_like(path: &Path, template: &Path) -> io::Result<File> {
    let descriptor = windows::Descriptor::of_file(template)?
        .map(|descriptor| descriptor.keeping_access(path, template))
        .transpose()?;
    let file = windows::create(path, PrivateOpen::CreateNew, descriptor.as_ref())?;
    // Creation drops the auto-inherited flag that later folder ACL changes rely on. A DACL
    // without the flag is already copied as is; re-inheriting would add the folder's entries a
    // second time.
    if let Some(descriptor) = descriptor.as_ref().filter(|d| d.inherits_automatically()) {
        descriptor.apply_inheriting(path)?;
    }
    Ok(file)
}

/// Replaces the ACL of an existing file with a private one.
#[cfg(windows)]
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    windows::Descriptor::private(path, Some(path))?.apply(path)
}

/// The file's ACL in SDDL. Tests use it to check that a file stayed private.
#[cfg(windows)]
pub fn access_rules(path: &Path) -> io::Result<String> {
    windows::Descriptor::of_file(path)?
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?
        .to_sddl()
}

/// The ACL [`open_private`] gives a new file at `path`, in SDDL, for tests to compare with.
#[cfg(windows)]
pub fn private_rules(path: &Path) -> io::Result<String> {
    windows::Descriptor::private(path, None)?.to_sddl()
}

/// Replaces `path` so that a crash never leaves a half-written file. An existing file keeps its
/// Unix mode or Windows ACL.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_write_with(path, false, |file| file.write_all(data))
}

/// Like [`atomic_write`], but only the owner can read the result.
pub fn atomic_write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_write_with(path, true, |file| file.write_all(data))
}

/// Writes a temporary file next to `path` and renames it over `path`. Ok once the new file
/// survives a crash. An error from flushing the directory after the rename is marked, since the
/// new file is already what readers see: see [`replaced_before_error`].
pub fn atomic_write_with<T>(
    path: &Path,
    private: bool,
    write: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    let tmp = replacement_path(path)?;
    let replaced = (|| -> io::Result<T> {
        let written = {
            let mut file = create_replacement(&tmp, path, private)?;
            let written = write(&mut file)?;
            file.sync_all()?;
            written
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if private {
                Some(0o600)
            } else {
                std::fs::metadata(path)
                    .ok()
                    .map(|m| m.permissions().mode() & 0o7777)
            };
            if let Some(mode) = mode {
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
            }
        }
        replace_file(&tmp, path)?;
        Ok(written)
    })();
    if replaced.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return replaced;
    }

    #[cfg(unix)]
    sync_directory(folder_of(path))
        .map_err(|error| io::Error::new(error.kind(), Replaced(error)))?;
    replaced
}

/// Whether [`atomic_write_private`] could replace `path`: creates the file it would write first,
/// and removes it. `path` is left as it is.
pub fn check_replaceable(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            format!("{} is a folder", path.display()),
        ));
    }
    let tmp = replacement_path(path)?;
    drop(create_replacement(&tmp, path, true)?);
    std::fs::remove_file(&tmp)
}

fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// A name beside `path` for the file that replaces it, which no other write uses.
fn replacement_path(path: &Path) -> io::Result<std::path::PathBuf> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("onetdns");
    let nonce = u64::from_le_bytes(crate::rng::try_random_array::<8>()?);
    Ok(folder_of(path).join(format!(
        ".{fname}.tmp.{}.{}.{nonce:016x}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )))
}

/// Creates the replacement for `target` with its final ACL: the rename gives `target` this
/// file's ACL, and restricting it afterwards would let another account open it first.
fn create_replacement(tmp: &Path, target: &Path, private: bool) -> io::Result<File> {
    if private {
        return create_private_replacing(tmp, target);
    }
    #[cfg(windows)]
    {
        create_new_like(tmp, target)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp)
    }
}

#[derive(Debug)]
struct Replaced(io::Error);

impl std::fmt::Display for Replaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The file was replaced, but flushing its folder to disk failed, so the change may not survive a power loss: {}",
            self.0
        )
    }
}

impl std::error::Error for Replaced {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// True when the atomic write failed after the new file was already in place.
pub fn replaced_before_error(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Replaced>())
}

/// Reads a whole file, failing with `FileTooLarge` when it holds more than `max_bytes`.
pub fn read_bytes_limited(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    read_limited(File::open(path)?, max_bytes)
}

/// [`read_bytes_limited`] for a file the caller opened, so a failed open can be told apart.
pub fn read_limited(file: File, max_bytes: u64) -> io::Result<Vec<u8>> {
    let size = file.metadata().map_or(0, |meta| meta.len()).min(max_bytes);
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "File exceeds the size limit",
        ));
    }
    Ok(bytes)
}

/// Like [`read_bytes_limited`], and fails with `InvalidData` on text that is not UTF-8.
pub fn read_text_limited(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bytes_limited(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Only a regular file: a FIFO or a device can block or never end.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Opening a FIFO waits for a writer without it; reads of a regular file ignore it.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Not a regular file",
        ));
    }
    Ok(file)
}

pub fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn read_paid(path: &Path, share: Share) -> io::Result<Paid<Vec<u8>>> {
    let file = open_regular(path)?;
    let len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    let mut bytes = Vec::new();
    // The read that finds the end needs a byte of room.
    let mut more = len.saturating_add(1);
    loop {
        if !share.reserve(&mut bytes, more, usize::MAX) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let room = bytes.capacity() - bytes.len();
        if (&file).take(room as u64).read_to_end(&mut bytes)? < room {
            return Ok(Paid::new(bytes, share));
        }
        more = 1;
    }
}

/// Like [`read_regular`], and fails with `InvalidData` on text that is not UTF-8.
pub fn read_regular_text(path: &Path) -> io::Result<String> {
    String::from_utf8(read_regular(path)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(all(unix, any(test, feature = "fs-test-faults")))]
thread_local! {
    /// Fails this thread's directory flushes while set.
    pub static FAIL_DIRECTORY_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    #[cfg(any(test, feature = "fs-test-faults"))]
    if FAIL_DIRECTORY_SYNC.with(std::cell::Cell::get) {
        return Err(io::Error::other("injected directory sync failure"));
    }
    File::open(directory)?.sync_all()
}

#[cfg(not(windows))]
pub fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::rename(src, dst)
}

/// Returns once the move has reached the disk.
#[cfg(windows)]
pub fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    let (src, dst) = (windows::wide(src), windows::wide(dst));
    retry_windows_replace(|| windows::move_replacing(&src, &dst))
}

/// Retries a replace that collided with an antivirus scan or another short exclusive open.
#[cfg(windows)]
fn retry_windows_replace(mut replace: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    // Waits at most 191 ms in total.
    const RETRIES: u32 = 8;
    for attempt in 0..=RETRIES {
        match replace() {
            Ok(()) => return Ok(()),
            Err(error)
                if attempt < RETRIES && matches!(error.raw_os_error(), Some(5 | 32 | 33)) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(1u64 << attempt.min(6)));
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("The Windows file replace retry loop always returns")
}

#[cfg(test)]
#[path = "../tests/unit/fs.rs"]
mod tests;
