//! Access is set at creation: a handle opened before a later restriction keeps reading.

mod stamp;
mod together;
#[cfg(windows)]
mod windows;

pub use stamp::FileStamp;
pub use together::{change_together, failed_at};

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::memory::{Paid, Share};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateOpen {
    CreateNew,
    /// An existing file keeps its access rules.
    Append,
}

/// Unix: 0600, no symlinks. Windows: a protected ACL.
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

/// Unix: 0700. Windows keeps the ACL it inherits.
pub fn create_dir_private(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)
}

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

/// Otherwise the replacement gets the folder's inherited ACL.
#[cfg(windows)]
pub fn create_new_like(path: &Path, template: &Path) -> io::Result<File> {
    let descriptor = windows::Descriptor::of_file(template)?
        .map(|descriptor| descriptor.keeping_access(path, template))
        .transpose()?;
    let file = windows::create(path, PrivateOpen::CreateNew, descriptor.as_ref())?;
    // Re-applied, as creation drops the auto-inherited flag that later folder changes need.
    if let Some(descriptor) = descriptor.as_ref().filter(|d| d.inherits_automatically()) {
        descriptor.apply_inheriting(path)?;
    }
    Ok(file)
}

#[cfg(windows)]
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    windows::Descriptor::private(path, Some(path))?.apply(path)
}

#[cfg(windows)]
pub fn access_rules(path: &Path) -> io::Result<String> {
    windows::Descriptor::of_file(path)?
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?
        .to_sddl()
}

#[cfg(windows)]
pub fn private_rules(path: &Path) -> io::Result<String> {
    windows::Descriptor::private(path, None)?.to_sddl()
}

/// An existing file keeps its mode or ACL.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_write_with(path, false, |file| file.write_all(data))
}

pub fn atomic_write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_write_with(path, true, |file| file.write_all(data))
}

/// The new file is in place already when flushing the directory fails.
pub fn atomic_write_with<T>(
    path: &Path,
    private: bool,
    write: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    let (staged, written) = Staged::write(path, private, write)?;
    staged.flush()?;
    staged.put()?;
    sync_folders([path])?;
    Ok(written)
}

pub struct Staged {
    beside: Option<PathBuf>,
    path: PathBuf,
}

impl Staged {
    pub fn write<T>(
        path: &Path,
        private: bool,
        write: impl FnOnce(&mut File) -> io::Result<T>,
    ) -> io::Result<(Self, T)> {
        let beside = replacement_path(path)?;
        let mut file = create_replacement(&beside, path, private)?;
        let staged = Self {
            beside: Some(beside),
            path: path.to_owned(),
        };
        let written = write(&mut file)?;
        #[cfg(unix)]
        if !private {
            if let Ok(replaced) = std::fs::metadata(path) {
                file.set_permissions(replaced.permissions())?;
            }
        }
        // Files whose blocks are allocated by their first flush share its journal commit.
        #[cfg(target_os = "linux")]
        // SAFETY: the call takes an open descriptor and no pointers.
        unsafe {
            use std::os::fd::AsRawFd;
            libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE);
        }
        #[cfg(not(target_os = "linux"))]
        file.sync_all()?;
        Ok((staged, written))
    }

    pub fn flush(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(beside) = &self.beside {
            File::open(beside)?.sync_all()?;
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn put(mut self) -> io::Result<()> {
        match &self.beside {
            Some(beside) => replace_file(beside, &self.path)?,
            None => std::fs::remove_file(&self.path).or_else(unless_absent)?,
        }
        self.beside = None;
        Ok(())
    }

    pub fn swap(self) -> io::Result<Self> {
        let mut held = Self {
            beside: None,
            path: self.path.clone(),
        };
        let beside = held.beside.insert(replacement_path(&self.path)?);
        match std::fs::hard_link(&self.path, &beside) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => held.beside = None,
            // Some filesystems have no hard links.
            Err(_) => {
                std::fs::copy(&self.path, beside)?;
            }
        }
        self.put()?;
        Ok(held)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some(beside) = &self.beside {
            let _ = std::fs::remove_file(beside);
        }
    }
}

fn unless_absent(error: io::Error) -> io::Result<()> {
    match error.kind() {
        io::ErrorKind::NotFound => Ok(()),
        _ => Err(error),
    }
}

pub fn sync_folders<'a>(replaced: impl IntoIterator<Item = &'a Path>) -> io::Result<()> {
    #[cfg(unix)]
    {
        let folders: std::collections::BTreeSet<&Path> =
            replaced.into_iter().map(folder_of).collect();
        for folder in folders {
            sync_directory(folder).map_err(|error| {
                let what = format!("Could not flush {} to disk, so the files replaced in it may not survive a power loss: {error}", folder.display());
                io::Error::new(error.kind(), what)
            })?;
        }
    }
    #[cfg(not(unix))]
    drop(replaced);
    Ok(())
}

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

fn replacement_path(path: &Path) -> io::Result<PathBuf> {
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

/// With its final ACL: restricted later, another account could open it first.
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

pub fn read_bytes_limited(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    read_limited(File::open(path)?, max_bytes)
}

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

pub fn read_text_limited(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bytes_limited(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// A FIFO or a device can block or never end.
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

pub fn read_regular_text(path: &Path) -> io::Result<String> {
    String::from_utf8(read_regular(path)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(all(unix, any(test, feature = "fs-test-faults")))]
thread_local! {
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

#[cfg(windows)]
pub fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    let (src, dst) = (windows::wide(src), windows::wide(dst));
    retry_windows_replace(|| windows::move_replacing(&src, &dst))
}

/// An antivirus scan can hold the file open for a moment.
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
