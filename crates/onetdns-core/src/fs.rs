//! Creates files whose access is settled at creation: private files for secrets, query logs and
//! dnstap output, and replacements that keep the ACL of the file they replace. Replaces files
//! whole, so a crash never leaves one half-written. Reads files only up to a size cap, or whole
//! when the operator chose the file.
//!
//! On Windows the ACL goes into the `CreateFileW` call itself. A file restricted after it is
//! created can be opened by another account in between, and that handle keeps reading whatever
//! is written later.

mod stamp;

pub use stamp::FileStamp;

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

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
pub fn atomic_write_with(
    path: &Path,
    private: bool,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let tmp = replacement_path(path)?;
    let replaced = (|| -> io::Result<()> {
        {
            let mut file = create_replacement(&tmp, path, private)?;
            write(&mut file)?;
            file.sync_all()?;
        }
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
        replace_file(&tmp, path)
    })();
    if let Err(error) = replaced {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }

    #[cfg(unix)]
    sync_directory(folder_of(path))
        .map_err(|error| io::Error::new(error.kind(), Replaced(error)))?;
    Ok(())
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
    use std::io::Read;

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

/// Reads a whole file the operator chose, whatever its size. Only a regular file is read: a FIFO
/// or a device can block or never end.
pub fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Opening a FIFO waits for a writer without it; reads of a regular file ignore it.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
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

#[cfg(windows)]
mod windows {
    use std::collections::BTreeSet;
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use super::PrivateOpen;

    /// `OW` is whoever owns the file, which changes with the account that writes it.
    const PRIVATE_RULES: &str = "(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
    const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const SE_FILE_OBJECT: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    // FILE_GENERIC_WRITE without FILE_WRITE_DATA, so every write lands at the end.
    const FILE_APPEND_ONLY: u32 = 0x0012_0114;
    const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x0000_0007;
    const CREATE_NEW: u32 = 1;
    const OPEN_ALWAYS: u32 = 4;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit_handle: i32,
    }

    #[link(name = "Advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *mut c_void,
            revision: u32,
            information: u32,
            sddl: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
        fn GetFileSecurityW(
            file_name: *const u16,
            information: u32,
            descriptor: *mut c_void,
            length: u32,
            needed: *mut u32,
        ) -> i32;
        fn SetFileSecurityW(
            file_name: *const u16,
            information: u32,
            descriptor: *mut c_void,
        ) -> i32;
        fn GetSecurityDescriptorControl(
            descriptor: *mut c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            descriptor: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut c_void,
            defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            information: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            class: u32,
            information: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
    }

    #[link(name = "Kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn CreateFileW(
            file_name: *const u16,
            access: u32,
            share: u32,
            security: *const SecurityAttributes,
            disposition: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
    }

    pub(super) fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(once(0)).collect()
    }

    /// Takes NUL-terminated paths from [`wide`].
    pub(super) fn move_replacing(src: &[u16], dst: &[u16]) -> io::Result<()> {
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
        // SAFETY: both buffers are NUL-terminated and outlive the call.
        let moved = unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn allow_rule(account: &str) -> String {
        format!("(A;;FA;;;{account})")
    }

    fn private_sddl(accounts: &BTreeSet<String>) -> String {
        let listed: String = accounts.iter().map(|account| allow_rule(account)).collect();
        format!("D:P{listed}{PRIVATE_RULES}")
    }

    /// Accounts a private file names besides `OW`. The owner alone is not enough: what an elevated
    /// process or a service writes is owned by Administrators or SYSTEM, which locks out the user
    /// who runs OnetDNS without elevation. Only account SIDs count; SDDL aliases such as `BA` and
    /// `WD` are groups or already listed.
    fn kept_accounts(
        current: &str,
        folder_owner: Option<&str>,
        file_owner: Option<&str>,
        protected_rules: Option<&str>,
    ) -> BTreeSet<String> {
        // A service has no user of its own, so the folder's owner stands in.
        let stand_in = folder_owner.filter(|_| current == "SY");
        let listed = protected_rules
            .into_iter()
            .flat_map(|rules| rules.split('('))
            .filter_map(|rule| rule.split(')').next()?.strip_prefix("A;;FA;;;"));
        [Some(current), stand_in, file_owner]
            .into_iter()
            .flatten()
            .chain(listed)
            .filter(|account| account.starts_with("S-"))
            .map(str::to_string)
            .collect()
    }

    /// Reads what [`kept_accounts`] needs. Anything unreadable only leaves the ACL narrower.
    fn accounts_for(file: &Path, replaced: Option<&Path>) -> io::Result<BTreeSet<String>> {
        let current = current_user()?;
        let folder = file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let rules = replaced
            .and_then(|path| Descriptor::of_file(path).ok().flatten())
            .filter(Descriptor::is_protected)
            .and_then(|descriptor| descriptor.to_sddl().ok());
        Ok(kept_accounts(
            &current,
            owner_of(folder).as_deref(),
            replaced.and_then(owner_of).as_deref(),
            rules.as_deref(),
        ))
    }

    fn owner_of(path: &Path) -> Option<String> {
        Descriptor::read(path, OWNER_SECURITY_INFORMATION)
            .ok()??
            .owner()
            .ok()
    }

    /// This process's account in SDDL form, so that well-known accounts come back as aliases.
    fn current_user() -> io::Result<String> {
        let mut token = null_mut();
        // SAFETY: the pseudo handle needs no closing and `token` receives a handle closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Holds TOKEN_USER and the longest SID. `u64` words keep its pointer aligned.
        let mut buffer = [0u64; 16];
        let mut returned = 0u32;
        // SAFETY: `token` is open and `buffer` has the length passed.
        let read = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as u32,
                &mut returned,
            )
        };
        let read_error = (read == 0).then(io::Error::last_os_error);
        // SAFETY: closes the handle opened above, once.
        unsafe { CloseHandle(token) };
        if let Some(error) = read_error {
            return Err(error);
        }
        // SAFETY: TOKEN_USER starts with a pointer to the SID, which lies inside `buffer`.
        let sid = unsafe { *buffer.as_ptr().cast::<*mut c_void>() };
        let mut text = null_mut();
        // SAFETY: `sid` is valid and `text` receives a LocalAlloc buffer freed below.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0;
        // SAFETY: the call wrote a NUL-terminated string.
        while unsafe { *text.add(length) } != 0 {
            length += 1;
        }
        // SAFETY: `length` units were just read from `text`.
        let raw = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
        // SAFETY: `text` came from LocalAlloc in the conversion call.
        unsafe { LocalFree(text.cast()) };
        Descriptor::from_sddl(&format!("O:{raw}"))?.owner()
    }

    /// A self-relative security descriptor holding a DACL.
    pub(super) enum Descriptor {
        /// From `ConvertStringSecurityDescriptorToSecurityDescriptorW`; freed with `LocalFree`.
        Local(*mut c_void),
        /// From `GetFileSecurityW`. `u64` words keep the pointer alignment it needs.
        Owned(Vec<u64>),
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            if let Descriptor::Local(memory) = *self {
                // SAFETY: the conversion call allocated this with LocalAlloc and nothing else frees it.
                unsafe { LocalFree(memory) };
            }
        }
    }

    impl Descriptor {
        /// A private ACL for `file`. `replaced` is the file it will replace, if any.
        pub(super) fn private(file: &Path, replaced: Option<&Path>) -> io::Result<Self> {
            Self::from_sddl(&private_sddl(&accounts_for(file, replaced)?))
        }

        /// This copy of `template`'s ACL, for `file` to replace it. A private ACL names the
        /// accounts that must keep access, since `OW` will mean the replacement's owner.
        pub(super) fn keeping_access(self, file: &Path, template: &Path) -> io::Result<Self> {
            let mut sddl = self.to_sddl()?;
            if !self.is_protected() || !sddl.contains(";;;OW)") {
                return Ok(self);
            }
            for account in accounts_for(file, Some(template))? {
                let rule = allow_rule(&account);
                if !sddl.contains(&rule) {
                    sddl.push_str(&rule);
                }
            }
            Self::from_sddl(&sddl)
        }

        pub(super) fn from_sddl(sddl: &str) -> io::Result<Self> {
            let sddl: Vec<u16> = sddl.encode_utf16().chain(once(0)).collect();
            let mut memory = null_mut();
            // SAFETY: `sddl` is NUL-terminated and `memory` receives a buffer that `Descriptor` frees.
            let converted = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut memory,
                    null_mut(),
                )
            };
            if converted == 0 || memory.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Descriptor::Local(memory))
        }

        /// The DACL of `path`, or `None` when the file does not exist.
        pub(super) fn of_file(path: &Path) -> io::Result<Option<Self>> {
            Self::read(path, DACL_SECURITY_INFORMATION)
        }

        fn read(path: &Path, information: u32) -> io::Result<Option<Self>> {
            let name = wide(path);
            let mut needed = 0u32;
            // SAFETY: a zero-length request with a null buffer only reports the size needed.
            let sized =
                unsafe { GetFileSecurityW(name.as_ptr(), information, null_mut(), 0, &mut needed) };
            if sized == 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(ERROR_FILE_NOT_FOUND) => return Ok(None),
                    Some(ERROR_INSUFFICIENT_BUFFER) => {}
                    _ => return Err(error),
                }
            }
            let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
            // SAFETY: `buffer` holds at least `needed` writable bytes.
            let read = unsafe {
                GetFileSecurityW(
                    name.as_ptr(),
                    information,
                    buffer.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            };
            if read == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(Descriptor::Owned(buffer)))
        }

        fn as_ptr(&self) -> *mut c_void {
            match self {
                Descriptor::Local(memory) => *memory,
                Descriptor::Owned(buffer) => buffer.as_ptr().cast_mut().cast(),
            }
        }

        pub(super) fn apply(&self, path: &Path) -> io::Result<()> {
            let name = wide(path);
            // SAFETY: `name` is NUL-terminated and the descriptor outlives the call, which only reads it.
            let applied = unsafe {
                SetFileSecurityW(name.as_ptr(), DACL_SECURITY_INFORMATION, self.as_ptr())
            };
            if applied == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn control(&self) -> Option<u16> {
            let mut control = 0u16;
            let mut revision = 0u32;
            // SAFETY: the descriptor is valid and both outputs are plain integers.
            let read =
                unsafe { GetSecurityDescriptorControl(self.as_ptr(), &mut control, &mut revision) };
            (read != 0).then_some(control)
        }

        /// Whether the DACL takes entries from its folder through automatic inheritance.
        pub(super) fn inherits_automatically(&self) -> bool {
            self.control().is_some_and(|control| {
                control & SE_DACL_AUTO_INHERITED != 0 && control & SE_DACL_PROTECTED == 0
            })
        }

        fn is_protected(&self) -> bool {
            self.control()
                .is_some_and(|control| control & SE_DACL_PROTECTED != 0)
        }

        /// Sets this DACL's explicit entries on `path` and inherits the rest from its folder.
        pub(super) fn apply_inheriting(&self, path: &Path) -> io::Result<()> {
            let mut present = 0i32;
            let mut dacl = null_mut();
            let mut defaulted = 0i32;
            // SAFETY: the descriptor is valid; `dacl` points into it and is used while it lives.
            let read = unsafe {
                GetSecurityDescriptorDacl(self.as_ptr(), &mut present, &mut dacl, &mut defaulted)
            };
            if read == 0 {
                return Err(io::Error::last_os_error());
            }
            if present == 0 {
                return Err(io::Error::other("The security descriptor has no DACL"));
            }
            let name = wide(path);
            // SAFETY: `name` is NUL-terminated and `dacl` stays valid for the call.
            let status = unsafe {
                SetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
                )
            };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            Ok(())
        }

        pub(super) fn to_sddl(&self) -> io::Result<String> {
            self.sddl(DACL_SECURITY_INFORMATION)
        }

        /// The owner as a SID string or an SDDL alias.
        fn owner(&self) -> io::Result<String> {
            let sddl = self.sddl(OWNER_SECURITY_INFORMATION)?;
            sddl.strip_prefix("O:")
                .map(str::to_string)
                .ok_or_else(|| io::Error::other("The security descriptor has no owner"))
        }

        fn sddl(&self, information: u32) -> io::Result<String> {
            let mut text = null_mut();
            let mut length = 0u32;
            // SAFETY: the descriptor is valid and `text` receives a LocalAlloc buffer freed below.
            let converted = unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    self.as_ptr(),
                    SDDL_REVISION_1,
                    information,
                    &mut text,
                    &mut length,
                )
            };
            if converted == 0 || text.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the call wrote `length` UTF-16 units, counting the terminating NUL.
            let units = unsafe { std::slice::from_raw_parts(text, length as usize) };
            let sddl = String::from_utf16_lossy(units)
                .trim_end_matches('\0')
                .to_string();
            // SAFETY: `text` came from LocalAlloc in the conversion call.
            unsafe { LocalFree(text.cast()) };
            Ok(sddl)
        }
    }

    pub(super) fn create(
        path: &Path,
        how: PrivateOpen,
        descriptor: Option<&Descriptor>,
    ) -> io::Result<File> {
        let name = wide(path);
        let (access, disposition) = match how {
            PrivateOpen::CreateNew => (GENERIC_WRITE, CREATE_NEW),
            PrivateOpen::Append => (FILE_APPEND_ONLY, OPEN_ALWAYS),
        };
        let attributes = descriptor.map(|descriptor| SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.as_ptr(),
            inherit_handle: 0,
        });
        let security = attributes
            .as_ref()
            .map_or(null(), |attributes| attributes as *const SecurityAttributes);
        // SAFETY: `name` is NUL-terminated and `security`, when set, points at live attributes.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                FILE_SHARE_READ_WRITE_DELETE,
                security,
                disposition,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned a valid handle that nothing else owns.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const USER: &str = "S-1-5-21-1-2-3-1001";
        const OTHER: &str = "S-1-5-21-1-2-3-1002";

        fn accounts(list: &[&str]) -> BTreeSet<String> {
            list.iter().map(|account| account.to_string()).collect()
        }

        #[test]
        fn a_private_acl_names_the_accounts_before_the_fixed_rules() {
            assert_eq!(
                private_sddl(&accounts(&[USER])),
                format!("D:P(A;;FA;;;{USER})(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)")
            );
        }

        #[test]
        fn an_elevated_user_stays_listed_when_administrators_own_the_file() {
            assert_eq!(
                kept_accounts(USER, Some("BA"), Some("BA"), None),
                accounts(&[USER])
            );
        }

        #[test]
        fn a_service_keeps_the_previous_owner_and_the_folder_owner() {
            assert_eq!(
                kept_accounts("SY", Some(OTHER), Some(USER), None),
                accounts(&[USER, OTHER])
            );
        }

        #[test]
        fn only_a_service_lets_the_folder_owner_stand_in() {
            assert_eq!(
                kept_accounts(USER, Some(OTHER), None, None),
                accounts(&[USER])
            );
        }

        #[test]
        fn a_second_service_write_keeps_the_account_named_by_the_first() {
            let rules = format!("D:P(A;;FA;;;{USER})(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)");
            assert_eq!(
                kept_accounts("SY", None, Some("SY"), Some(&rules)),
                accounts(&[USER])
            );
        }

        #[test]
        fn groups_and_partial_rights_are_not_kept() {
            let rules = format!("D:P(A;;FA;;;WD)(A;;FR;;;{USER})(D;;FA;;;{OTHER})");
            assert!(kept_accounts("SY", None, Some("BU"), Some(&rules)).is_empty());
        }

        #[test]
        fn the_current_account_can_be_read() {
            let account = current_user().unwrap();
            assert!(
                !account.is_empty() && !account.starts_with("O:"),
                "{account}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_scratch::ScratchDir;

    fn temporaries_of(path: &Path) -> usize {
        let prefix = format!(
            ".{}.tmp.",
            path.file_name().and_then(|name| name.to_str()).unwrap()
        );
        std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .count()
    }

    #[test]
    fn a_failed_streaming_write_keeps_the_previous_file_and_no_temporary() {
        let dir = ScratchDir::new();
        let path = dir.join("stream");
        atomic_write(&path, b"previous").unwrap();
        let result = atomic_write_with(&path, false, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("injected streaming failure"))
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        assert_eq!(
            temporaries_of(&path),
            0,
            "실패한 스트리밍 임시 파일이 남으면 안 됩니다"
        );
    }

    #[test]
    fn a_failed_replace_reports_failure_and_leaves_no_temporary() {
        let target = ScratchDir::new();

        let error = atomic_write(&target, b"data").unwrap_err();
        assert!(!replaced_before_error(&error));
        assert!(target.is_dir());
        let leftovers = temporaries_of(&target);
        assert_eq!(leftovers, 0, "교체에 실패한 임시 파일이 남으면 안 됩니다");
    }

    #[test]
    /// The check leaves the file as it was and no temporary behind, and a folder fails it, as
    /// replacing one does.
    fn checking_a_replacement_writes_nothing() {
        let dir = ScratchDir::new();
        let path = dir.join("kept");
        std::fs::write(&path, b"previous").unwrap();
        check_replaceable(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        assert_eq!(temporaries_of(&path), 0, "확인용 임시 파일이 남았습니다");
        check_replaceable(&dir.join("missing")).unwrap();
        assert!(!dir.join("missing").exists());
        assert!(
            check_replaceable(&dir).is_err(),
            "폴더를 바꿀 수 있다고 했습니다"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_directory_flush_says_the_file_was_already_replaced() {
        let dir = ScratchDir::new();
        let path = dir.join("directory-sync");
        atomic_write(&path, b"previous").unwrap();
        FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
        let result = atomic_write(&path, b"next");
        FAIL_DIRECTORY_SYNC.with(|fail| fail.set(false));
        let on_disk = std::fs::read(&path).unwrap();
        assert!(
            replaced_before_error(&result.unwrap_err()),
            "새 파일이 이미 보인다는 것을 호출자가 알 수 있어야 합니다"
        );
        assert_eq!(on_disk, b"next");
    }

    #[cfg(unix)]
    #[test]
    fn a_private_write_tightens_an_open_file_and_a_plain_one_keeps_its_mode() {
        let dir = ScratchDir::new();
        use std::os::unix::fs::PermissionsExt;

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let path = dir.join("mode");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        atomic_write(&path, b"plain").unwrap();
        assert_eq!(mode(&path), 0o640, "일반 교체는 기존 권한을 지켜야 합니다");
        atomic_write_private(&path, b"private").unwrap();
        assert_eq!(
            mode(&path),
            0o600,
            "비공개 교체는 소유자만 읽게 해야 합니다"
        );
    }

    #[cfg(windows)]
    #[test]
    fn rewriting_a_private_file_keeps_its_acl() {
        let dir = ScratchDir::new();
        let path = dir.join("acl");
        atomic_write_private(&path, b"control_token = \"a\"\n").unwrap();
        let private = access_rules(&path).unwrap();
        assert_eq!(private, private_rules(&path).unwrap());

        atomic_write(&path, b"control_token = \"b\"\n").unwrap();

        let rules = access_rules(&path).unwrap();
        assert_eq!(rules, private);
    }

    #[cfg(windows)]
    #[test]
    fn windows_replace_retries_only_transient_file_conflicts() {
        for raw_error in [5, 32, 33] {
            let mut attempts = 0;
            retry_windows_replace(|| {
                attempts += 1;
                if attempts < 3 {
                    Err(io::Error::from_raw_os_error(raw_error))
                } else {
                    Ok(())
                }
            })
            .unwrap();
            assert_eq!(attempts, 3);
        }

        let mut exhausted_attempts = 0;
        let error = retry_windows_replace(|| {
            exhausted_attempts += 1;
            Err(io::Error::from_raw_os_error(32))
        })
        .unwrap_err();
        assert_eq!(exhausted_attempts, 9);
        assert_eq!(error.raw_os_error(), Some(32));

        let mut permanent_attempts = 0;
        let error = retry_windows_replace(|| {
            permanent_attempts += 1;
            Err(io::Error::from_raw_os_error(87))
        })
        .unwrap_err();
        assert_eq!(permanent_attempts, 1);
        assert_eq!(error.raw_os_error(), Some(87));
    }

    #[cfg(windows)]
    #[test]
    fn a_new_private_file_is_created_with_the_private_acl() {
        let dir = ScratchDir::new();
        for how in [PrivateOpen::CreateNew, PrivateOpen::Append] {
            let path = dir.join(format!("{how:?}"));
            let expected = private_rules(&path).unwrap();
            open_private(&path, how).unwrap().write_all(b"x").unwrap();
            assert_eq!(access_rules(&path).unwrap(), expected, "{how:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn appending_keeps_the_acl_of_an_existing_file() {
        let dir = ScratchDir::new();
        let path = dir.join("append");
        std::fs::write(&path, b"a").unwrap();
        let inherited = access_rules(&path).unwrap();
        assert_ne!(inherited, private_rules(&path).unwrap());
        open_private(&path, PrivateOpen::Append)
            .unwrap()
            .write_all(b"b")
            .unwrap();
        assert_eq!(access_rules(&path).unwrap(), inherited);
        assert_eq!(std::fs::read(&path).unwrap(), b"ab");
    }

    #[cfg(windows)]
    #[test]
    fn a_replacement_starts_with_the_acl_of_the_file_it_replaces() {
        let dir = ScratchDir::new();
        let private = dir.join("private");
        std::fs::write(&private, b"secret").unwrap();
        restrict_to_owner(&private).unwrap();
        assert_eq!(
            access_rules(&private).unwrap(),
            private_rules(&private).unwrap()
        );

        let plain = dir.join("plain");
        std::fs::write(&plain, b"public").unwrap();

        for template in [&private, &plain] {
            let replacement = template.with_extension("replacement");
            drop(create_new_like(&replacement, template).unwrap());
            assert_eq!(
                access_rules(&replacement).unwrap(),
                access_rules(template).unwrap()
            );
        }

        let missing = dir.join("missing");
        let replacement = dir.join("replacement");
        drop(create_new_like(&replacement, &missing).unwrap());
        assert_eq!(
            access_rules(&replacement).unwrap(),
            access_rules(&plain).unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_private_acl_from_before_accounts_were_named_gains_the_running_account() {
        let dir = ScratchDir::new();
        let old = dir.join("old");
        std::fs::write(&old, b"secret").unwrap();
        windows::Descriptor::from_sddl("D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)")
            .unwrap()
            .apply(&old)
            .unwrap();
        let replacement = dir.join("replacement");
        drop(create_new_like(&replacement, &old).unwrap());
        let rules = access_rules(&replacement).unwrap();
        let expected = private_rules(&replacement).unwrap();
        let sorted = |sddl: &str| {
            let mut rules: Vec<String> = sddl.split('(').map(str::to_string).collect();
            rules.sort();
            rules
        };
        assert_eq!(sorted(&rules), sorted(&expected));
    }

    #[cfg(windows)]
    #[test]
    fn a_replacement_copies_an_acl_that_does_not_inherit_automatically() {
        // SetFileSecurityW leaves out the auto-inherited flag, as on some CI runners' temp folders.
        let folder = ScratchDir::new();
        windows::Descriptor::from_sddl("D:(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)")
            .unwrap()
            .apply(&folder)
            .unwrap();
        let template = folder.join("template");
        std::fs::write(&template, b"x").unwrap();
        let replacement = folder.join("replacement");
        drop(create_new_like(&replacement, &template).unwrap());
        let rules = (
            access_rules(&template).unwrap(),
            access_rules(&replacement).unwrap(),
        );
        assert_eq!(rules.1, rules.0);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_private_file_is_mode_0600_and_appending_keeps_an_existing_mode() {
        let dir = ScratchDir::new();
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        let path = dir.join("new");
        drop(open_private(&path, PrivateOpen::CreateNew).unwrap());
        assert_eq!(mode(&path), 0o600);
        std::fs::remove_file(&path).unwrap();

        drop(open_private(&path, PrivateOpen::Append).unwrap());
        assert_eq!(mode(&path), 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        open_private(&path, PrivateOpen::Append)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert_eq!(mode(&path), 0o640);
    }

    #[test]
    fn creating_a_private_file_refuses_an_existing_path() {
        let dir = ScratchDir::new();
        let path = dir.join("exists");
        std::fs::write(&path, b"keep").unwrap();
        let error = open_private(&path, PrivateOpen::CreateNew).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    }

    #[test]
    fn an_unnamed_file_is_out_of_reach_and_gone_once_closed() {
        let dir = ScratchDir::new();
        let names = || -> Vec<_> {
            let entries = std::fs::read_dir(&*dir).unwrap();
            entries.map(|entry| entry.unwrap().path()).collect()
        };
        let file = unnamed_copy(&dir, b"held".as_slice()).unwrap();
        assert_eq!(io::read_to_string(&file).unwrap(), "held");
        for name in names() {
            assert!(File::open(name).is_err(), "쥐고 있는 파일이 열립니다");
        }
        drop(file);
        assert!(names().is_empty(), "닫은 파일이 남았습니다");
    }

    #[test]
    fn bounded_text_reader_rejects_oversized_and_invalid_utf8_files() {
        let dir = ScratchDir::new();
        let path = dir.join("bounded-text");
        std::fs::write(&path, b"12345").unwrap();
        let error = read_text_limited(&path, 4).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(read_text_limited(&path, 5).unwrap(), "12345");
        assert_eq!(read_bytes_limited(&path, u64::MAX).unwrap(), b"12345");
        std::fs::write(&path, [0xff]).unwrap();
        assert!(read_text_limited(&path, 5).is_err());
    }

    #[test]
    fn operator_files_are_read_only_when_regular() {
        let dir = ScratchDir::new();
        let path = dir.join("operator");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(read_regular(&path).unwrap(), b"12345");
        assert_eq!(read_regular_text(&path).unwrap(), "12345");
        assert_eq!(
            read_regular(&dir.join("missing")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(read_regular(&dir).is_err(), "디렉터리를 파일로 읽었습니다");
        std::fs::write(&path, [0xff]).unwrap();
        assert_eq!(
            read_regular_text(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[cfg(unix)]
    #[test]
    /// A writer comes two seconds late, so an open that waits for one ends instead of hanging, and
    /// shows in the time taken.
    fn operator_files_refuse_fifos_and_devices_without_waiting() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;
        use std::time::{Duration, Instant};

        let dir = ScratchDir::new();
        let fifo = dir.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: mkfifo reads only the NUL-terminated path, which outlives the call.
        let made = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
        assert_eq!(made, 0, "{}", io::Error::last_os_error());
        let late_writer = fifo.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(late_writer);
        });
        let started = Instant::now();
        let error = read_regular(&fifo).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "FIFO 를 여는 데서 쓰는 쪽을 기다렸습니다"
        );
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            read_regular(Path::new("/dev/null")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
