use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub struct ScratchDir(PathBuf);

impl ScratchDir {
    /// Canonical, as the code under test reports paths.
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
#[path = "../tests/unit/test_scratch.rs"]
mod tests;
