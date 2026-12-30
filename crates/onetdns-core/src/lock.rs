//! An exclusive lock on a file, for state that only one process may write.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Held until dropped. The OS releases it when the process ends, however it ends.
pub struct FileLock {
    _file: File,
}

impl FileLock {
    /// Creates the file if it is missing and takes the lock without waiting. None while another
    /// holder has it, this process included; other handles to the file do not count. On Windows no
    /// other handle can read or write the file while it is held.
    pub fn try_new(path: &Path) -> io::Result<Option<Self>> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(path)?;
        Ok(try_lock(&file)?.then(|| FileLock { _file: file }))
    }
}

impl Drop for FileLock {
    /// Unlocks first: closing alone may release the lock only later. The result is ignored, as
    /// closing releases it in the end.
    fn drop(&mut self) {
        unlock(&self._file);
    }
}

#[cfg(unix)]
fn try_lock(file: &File) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;

    loop {
        // SAFETY: `file` is open.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK) => return Ok(false),
            _ => return Err(error),
        }
    }
}

/// A child another thread spawns meanwhile holds a copy of the descriptor until it execs, and
/// flock holds until every copy closes.
#[cfg(unix)]
fn unlock(file: &File) {
    use std::os::unix::io::AsRawFd;

    // SAFETY: the descriptor stays open while `file` lives.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
}

#[cfg(windows)]
fn try_lock(file: &File) -> io::Result<bool> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut c_void,
    }

    #[link(name = "Kernel32")]
    extern "system" {
        fn LockFileEx(
            file: *mut c_void,
            flags: u32,
            reserved: u32,
            length_low: u32,
            length_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    let mut from_start = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        event: std::ptr::null_mut(),
    };
    // SAFETY: the handle is open, and the call returns at once and keeps no pointer.
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            u32::MAX,
            u32::MAX,
            &mut from_start,
        )
    };
    if locked != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(ERROR_LOCK_VIOLATION) => Ok(false),
        _ => Err(error),
    }
}

/// Windows releases the locks of a closed handle when it gets to them.
#[cfg(windows)]
fn unlock(file: &File) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "Kernel32")]
    extern "system" {
        fn UnlockFile(
            file: *mut c_void,
            offset_low: u32,
            offset_high: u32,
            length_low: u32,
            length_high: u32,
        ) -> i32;
    }

    // SAFETY: the handle stays open while `file` lives.
    unsafe { UnlockFile(file.as_raw_handle(), 0, 0, u32::MAX, u32::MAX) };
}

#[cfg(test)]
#[path = "../tests/unit/lock.rs"]
mod tests;
