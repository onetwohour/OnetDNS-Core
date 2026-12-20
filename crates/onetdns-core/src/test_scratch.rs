//! Directories for tests, removed however the test ends: a test that deletes its files as its last
//! step leaves them behind whenever an assertion before that step fails.

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// A new empty directory under the system temporary directory, removed on drop.
pub struct ScratchDir(PathBuf);

impl ScratchDir {
    /// The path is canonical, with symlinks resolved, so it compares equal to what the code under
    /// test reports for files inside it.
    #[expect(
        clippy::new_without_default,
        reason = "each call creates a directory on disk"
    )]
    #[allow(clippy::disallowed_methods)]
    pub fn new() -> Self {
        // macOS clocks tick in microseconds, so tests starting together can read the same time.
        static CREATED: AtomicU32 = AtomicU32::new(0);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before 1970")
            .as_nanos();
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
        // Windows canonical paths are verbatim (\\?\C:\...), which a running image does not report.
        #[cfg(windows)]
        let base = PathBuf::from(
            base.to_str()
                .and_then(|path| path.strip_prefix(r"\\?\"))
                .filter(|path| Path::new(path).is_absolute())
                .expect("a temporary directory that starts with a drive letter"),
        );
        let dir = base.join(format!(
            "onetdns-test-{}-{unique}-{}",
            std::process::id(),
            CREATED.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).expect("creating the test directory");
        Self(dir)
    }
}

impl Deref for ScratchDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for ScratchDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_goes_even_when_the_test_fails() {
        let kept = std::panic::catch_unwind(|| {
            let scratch = ScratchDir::new();
            std::fs::write(scratch.join("file"), b"x").unwrap();
            let path = scratch.to_path_buf();
            std::panic::panic_any(path);
        })
        .unwrap_err();
        let path = kept.downcast::<PathBuf>().unwrap();
        assert!(!path.exists(), "{}", path.display());
    }
}
