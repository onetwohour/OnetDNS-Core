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
    /// holder has it, this process included.
    pub fn try_new(path: &Path) -> io::Result<Option<Self>> {
        Ok(try_lock(path)?.map(|file| FileLock { _file: file }))
    }
}

#[cfg(unix)]
impl Drop for FileLock {
    /// Unlocks before closing: a child another thread spawns meanwhile holds a copy of the
    /// descriptor until it execs, and flock holds until every copy closes. The result is ignored,
    /// since closing every copy releases it anyway.
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;

        // SAFETY: the descriptor stays open while `self._file` lives.
        unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(unix)]
fn try_lock(path: &Path) -> io::Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    loop {
        // SAFETY: `file` is open.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(file));
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK) => return Ok(None),
            _ => return Err(error),
        }
    }
}

/// Opening without sharing fails while any other handle has the file open.
#[cfg(windows)]
fn try_lock(path: &Path) -> io::Result<Option<File>> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "onetdns-lock-{name}-{}-{}",
            std::process::id(),
            crate::unix_now_ms()
        ))
    }

    #[test]
    fn one_holder_at_a_time() {
        let path = scratch("held");
        let held = FileLock::try_new(&path)
            .unwrap()
            .expect("아무도 쥐지 않은 잠금을 쥐지 못했다");
        assert!(
            FileLock::try_new(&path).unwrap().is_none(),
            "쥔 잠금을 또 쥐었다"
        );
        drop(held);
        assert!(
            FileLock::try_new(&path).unwrap().is_some(),
            "놓은 잠금을 쥐지 못했다"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    /// A duplicate handle to the same open file stands in for a child that inherited it.
    fn a_released_lock_ignores_inherited_handles() {
        let path = scratch("inherited");
        let held = FileLock::try_new(&path).unwrap().unwrap();
        let inherited = held._file.try_clone().unwrap();
        drop(held);
        assert!(
            FileLock::try_new(&path).unwrap().is_some(),
            "물려받은 핸들이 남아 놓은 잠금을 쥐지 못했다"
        );
        drop(inherited);
        let _ = std::fs::remove_file(&path);
    }
}
