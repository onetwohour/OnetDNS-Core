//! Tells whether a file changed since it was last looked at, without reading it.

use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// FAT keeps times to two seconds, the coarsest of any file system in use.
const COARSEST_TICK: Duration = Duration::from_secs(2);

/// How the file at a path stood when it was looked at, which can be that there was none. Every
/// write, replacement and restore gives another one, even when the modification time is put back.
/// Take it before reading the file, so that a write during the read shows too.
#[derive(Clone, Copy, Debug)]
pub struct FileStamp {
    /// None for no file.
    mark: Option<Mark>,
    /// The last change lies further back than a clock tick, so a later one carries another time.
    settled: bool,
}

/// What the file system says of a file's identity and changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    volume: u64,
    file: u64,
    len: u64,
    modified: Duration,
    /// Set by the file system at every change, which programs cannot put back.
    changed: Duration,
}

impl FileStamp {
    /// Follows a symbolic link to the file it names.
    pub fn of(path: &Path) -> io::Result<Self> {
        Self::taken_at(path, SystemTime::now())
    }

    fn taken_at(path: &Path, now: SystemTime) -> io::Result<Self> {
        let mark = match Mark::of(path) {
            Ok(mark) => Some(mark),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let settled = mark.is_none_or(|mark| {
            now.duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .and_then(|now| (now + BEFORE_1970).checked_sub(mark.changed))
                .is_some_and(|age| age >= COARSEST_TICK)
        });
        Ok(Self { mark, settled })
    }

    /// Whether there was a file.
    pub fn exists(&self) -> bool {
        self.mark.is_some()
    }

    /// Whether the file is as it was at `earlier`. One that changed within a clock tick before
    /// `earlier` may have changed again under the same time, so it does not count as unchanged.
    pub fn unchanged_since(&self, earlier: &Self) -> bool {
        earlier.settled && self.mark == earlier.mark
    }
}

/// How long before 1970 the times of [`Mark`] begin.
#[cfg(not(windows))]
const BEFORE_1970: Duration = Duration::ZERO;

#[cfg(unix)]
impl Mark {
    fn of(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;

        // A time before 1970 counts as 1970: only whether it moves matters.
        let time = |secs: i64, nanos: i64| {
            Duration::new(
                u64::try_from(secs).unwrap_or(0),
                u32::try_from(nanos).unwrap_or(0),
            )
        };
        let meta = std::fs::metadata(path)?;
        Ok(Self {
            volume: meta.dev(),
            file: meta.ino(),
            len: meta.len(),
            modified: time(meta.mtime(), meta.mtime_nsec()),
            changed: time(meta.ctime(), meta.ctime_nsec()),
        })
    }
}

#[cfg(windows)]
use windows::BEFORE_1970;

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::time::Duration;

    use super::Mark;

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x0000_0007;
    /// Lets a directory be opened.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_BASIC_INFO_CLASS: u32 = 0;

    /// FILETIME counts from 1601.
    pub(super) const BEFORE_1970: Duration = Duration::from_secs(11_644_473_600);

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        attributes: u32,
        created: FileTime,
        accessed: FileTime,
        written: FileTime,
        volume: u32,
        len_high: u32,
        len_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileBasicInfo {
        created: i64,
        accessed: i64,
        written: i64,
        changed: i64,
        attributes: u32,
    }

    #[link(name = "Kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            file: *mut c_void,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            file: *mut c_void,
            class: u32,
            information: *mut c_void,
            size: u32,
        ) -> i32;
    }

    impl Mark {
        pub(super) fn of(path: &Path) -> io::Result<Self> {
            let file = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ_WRITE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)?;
            let mut identity = ByHandleFileInformation::default();
            let mut times = FileBasicInfo::default();
            // SAFETY: the handle is open, and both structs are laid out as their calls write them.
            let read = unsafe {
                GetFileInformationByHandle(file.as_raw_handle(), &mut identity) != 0
                    && GetFileInformationByHandleEx(
                        file.as_raw_handle(),
                        FILE_BASIC_INFO_CLASS,
                        (&mut times as *mut FileBasicInfo).cast(),
                        size_of::<FileBasicInfo>() as u32,
                    ) != 0
            };
            if !read {
                return Err(io::Error::last_os_error());
            }
            let wide = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
            // FAT keeps no change time and gives 0.
            let changed = if times.changed == 0 {
                times.written
            } else {
                times.changed
            };
            Ok(Self {
                volume: u64::from(identity.volume),
                file: wide(identity.index_high, identity.index_low),
                len: wide(identity.len_high, identity.len_low),
                modified: since_1601(times.written),
                changed: since_1601(changed),
            })
        }
    }

    fn since_1601(ticks: i64) -> Duration {
        const TICKS_PER_SEC: u64 = 10_000_000;
        let ticks = u64::try_from(ticks).unwrap_or(0);
        Duration::new(ticks / TICKS_PER_SEC, (ticks % TICKS_PER_SEC) as u32 * 100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_scratch::ScratchDir;

    fn later(path: &Path, secs: u64) -> FileStamp {
        let now = SystemTime::now() + Duration::from_secs(secs);
        FileStamp::taken_at(path, now).unwrap()
    }

    #[test]
    fn an_edit_that_keeps_the_length_and_the_modification_time_shows() {
        let dir = ScratchDir::new();
        let path = dir.join("zone");
        std::fs::write(&path, "one").unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let before = later(&path, 60);
        assert!(later(&path, 60).unchanged_since(&before));

        // Long enough for the clock the file system stamps changes with to move on.
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&path, "two").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
        assert!(
            !later(&path, 60).unchanged_since(&before),
            "수정 시각을 되돌린 편집을 알아채지 못했습니다"
        );
    }

    #[test]
    fn a_file_put_in_the_place_of_another_or_of_none_shows() {
        let dir = ScratchDir::new();
        let path = dir.join("zone");
        let absent = FileStamp::of(&path).unwrap();
        assert!(!absent.exists());
        assert!(FileStamp::of(&path).unwrap().unchanged_since(&absent));

        std::fs::write(&path, "one").unwrap();
        let before = later(&path, 60);
        assert!(before.exists() && !before.unchanged_since(&absent));
        let other = dir.join("backup");
        std::fs::write(&other, "two").unwrap();
        std::fs::rename(&other, &path).unwrap();
        assert!(!later(&path, 60).unchanged_since(&before));
        std::fs::remove_file(&path).unwrap();
        assert!(!later(&path, 60).unchanged_since(&before));
    }

    #[test]
    /// Two writes within one tick of the file system's clock carry the same time.
    fn a_file_just_written_does_not_count_as_unchanged() {
        let dir = ScratchDir::new();
        let path = dir.join("zone");
        std::fs::write(&path, "one").unwrap();
        let just_written = later(&path, 0);
        assert!(!later(&path, 60).unchanged_since(&just_written));
        assert!(later(&path, 60).unchanged_since(&later(&path, 3)));
    }
}
