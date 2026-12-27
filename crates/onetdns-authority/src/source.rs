//! Where zone data comes from. Files, directories, memory, and the database backends all implement
//! one trait. Text-based sources end in parse_zone, so guarding the parser guards every input path.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use crate::budget::{SourceZones, SOURCE_ZONES, ZONE_BYTES};

/// Regular files only: a device or FIFO has no real length, and opening a FIFO blocks.
pub(crate) fn read_file_limited(path: &Path, max: u64, kind: &str) -> Result<Vec<u8>, String> {
    let shown = path.display();
    if !std::fs::metadata(path)
        .map_err(|e| format!("{shown}: {e}"))?
        .is_file()
    {
        return Err(format!("{shown}: {kind} file is not a regular file"));
    }
    onetdns_core::fs::read_bytes_limited(path, max).map_err(|e| {
        if e.kind() == std::io::ErrorKind::FileTooLarge {
            format!("{shown}: {kind} file exceeds the size limit")
        } else {
            format!("{shown}: {e}")
        }
    })
}

/// Rejects non-UTF-8.
pub fn read_zone_text(path: &Path) -> Result<String, String> {
    let bytes = read_file_limited(path, ZONE_BYTES as u64, "zone")?;
    String::from_utf8(bytes).map_err(|_| format!("{}: not valid UTF-8", path.display()))
}

/// None when the file does not exist; an error when it exists but cannot be read.
pub fn read_zone_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
        Ok(_) => read_file_limited(path, ZONE_BYTES as u64, "zone").map(Some),
    }
}

/// Where the text of a zone is kept and how it is read. A change to the zone keeps its home.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZoneHome {
    /// What gave the zone, such as a configured source, whose watcher removes the zone once the
    /// source no longer has it.
    pub source: Option<Arc<str>>,
    /// The file that holds the text.
    pub file: Option<Arc<Path>>,
    /// What relative names in the text are read against until its first `$ORIGIN`.
    pub origin: Option<Arc<str>>,
}

/// Content digest of the text a zone was read from. Two reads of the same text give the same zone,
/// and before rewriting a zone file this server compares it with the file's current digest so
/// outside edits are not overwritten. Modification times are coarse and editors may preserve them,
/// so content is compared instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDigest([u8; 32]);

impl SourceDigest {
    pub fn of(bytes: &[u8]) -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::digest(bytes).into())
    }

    /// The digest of `text`, and whether `text` ends with the line [`mark_signed`] wrote, with
    /// nothing above it changed since.
    pub fn of_marked(text: &str) -> (Self, bool) {
        use sha2::Digest;
        let body = text.strip_suffix('\n').unwrap_or(text);
        let mark = body.rfind('\n').map_or(0, |end| end + 1);
        let mut hasher = sha2::Sha256::new();
        hasher.update(&text.as_bytes()[..mark]);
        let above: [u8; 32] = hasher.clone().finalize().into();
        hasher.update(&text.as_bytes()[mark..]);
        let marked = text[mark..]
            .strip_prefix(SIGNED_MARK)
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(onetdns_core::from_lower_hex_array)
            == Some(above);
        (Self(hasher.finalize().into()), marked)
    }
}

/// Ends each zone file this server signs and saves, before the SHA-256 of the text above it.
const SIGNED_MARK: &str = ";; SHA-256 of the signed zone above, as OnetDNS saved it: ";

/// Ends `text`, a zone this server signed, with the line [`SourceDigest::of_marked`] looks for, and
/// returns the digest of the result. A start reuses signatures unverified, and only from a file
/// that still ends with that line.
pub fn mark_signed(text: &mut String) -> SourceDigest {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(text.as_bytes());
    let above: [u8; 32] = hasher.clone().finalize().into();
    let mark = text.len();
    text.push_str(SIGNED_MARK);
    onetdns_core::push_hex(text, &above);
    text.push('\n');
    hasher.update(&text.as_bytes()[mark..]);
    SourceDigest(hasher.finalize().into())
}

/// Every source parses through this, so a zone read twice from the same text is recognized as
/// unchanged, and no source takes a zone text another would refuse.
pub fn parse_source_zone(text: &str, default_origin: &str) -> Result<Zone, String> {
    fits_zone_text(text)?;
    let zone = parse_zone(text, default_origin)?;
    Ok(zone
        .with_source_digest(SourceDigest::of(text.as_bytes()))
        .with_home(ZoneHome {
            origin: Some(default_origin.into()),
            ..ZoneHome::default()
        }))
}

/// Whether a source takes `text` as one zone. A zone this server writes to a file must pass too, or
/// the file would not load again.
pub fn fits_zone_text(text: &str) -> Result<(), String> {
    if text.len() > ZONE_BYTES {
        return Err(format!(
            "The zone text exceeds the size limit ({} MiB)",
            ZONE_BYTES >> 20
        ));
    }
    Ok(())
}

pub fn load_zone_file(path: &Path, default_origin: &str) -> Result<Zone, String> {
    let text = read_zone_text(path)?;
    let mut zone =
        parse_source_zone(&text, default_origin).map_err(|e| format!("{}: {e}", path.display()))?;
    zone.home.file = Some(path.into());
    Ok(zone)
}

use crate::{parse_zone, Zone, ZoneStore};

pub trait ZoneSource: Send + Sync {
    /// Fails entirely if any zone fails: swapping in a half-filled store would make the other zones
    /// seem to vanish.
    fn load(&self) -> Result<ZoneStore, String>;

    /// Defaults to false: a source that cannot detect changes is safer not reread.
    fn changed_since(&self, _last: SystemTime) -> bool {
        false
    }

    fn describe(&self) -> String;
}

/// Zone files with explicit origins.
pub struct FileZoneSource {
    pub zones: Vec<(String, PathBuf)>,
}

impl FileZoneSource {
    pub fn new(zones: Vec<(String, PathBuf)>) -> Self {
        FileZoneSource { zones }
    }

    fn newest_mtime(&self) -> Option<SystemTime> {
        self.zones.iter().filter_map(|(_, p)| file_mtime(p)).max()
    }
}

impl ZoneSource for FileZoneSource {
    /// An empty origin is the root.
    fn load(&self) -> Result<ZoneStore, String> {
        SourceZones::collect(self.zones.iter().map(|(origin, path)| {
            let o = if origin.is_empty() {
                "."
            } else {
                origin.as_str()
            };
            load_zone_file(path, o)
        }))
    }

    fn changed_since(&self, last: SystemTime) -> bool {
        self.newest_mtime().map(|m| m > last).unwrap_or(false)
    }

    fn describe(&self) -> String {
        format!("file({} zones)", self.zones.len())
    }
}

/// Reads every zone-extension file in a directory.
pub struct DirZoneSource {
    pub dir: PathBuf,
}

impl DirZoneSource {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        DirZoneSource { dir: dir.into() }
    }

    /// Sorted. Past the limit it errors instead of truncating: silently dropping files would start
    /// normally with some zones missing, and their names would get NXDOMAIN.
    fn zone_files_with_limit(&self, limit: usize) -> Result<Vec<PathBuf>, String> {
        let mut out = Vec::new();
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|error| format!("{}: {error}", self.dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("{}: {error}", self.dir.display()))?;
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("zone") {
                continue;
            }
            if out.len() >= limit {
                return Err(format!(
                    "{}: more than {limit} zone files",
                    self.dir.display()
                ));
            }
            out.push(path);
        }
        out.sort();
        Ok(out)
    }

    fn zone_files(&self) -> Result<Vec<PathBuf>, String> {
        self.zone_files_with_limit(SOURCE_ZONES)
    }

    /// Includes the directory itself, to catch files added or removed.
    fn newest_mtime(&self) -> Result<Option<SystemTime>, String> {
        let mut newest = file_mtime(&self.dir);
        for p in self.zone_files()? {
            let m = file_mtime(&p);
            newest = match (newest, m) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        Ok(newest)
    }
}

impl ZoneSource for DirZoneSource {
    /// The file name without extension is the origin; a directive in the file can override it.
    fn load(&self) -> Result<ZoneStore, String> {
        SourceZones::collect(self.zone_files()?.iter().map(|path| {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(".");
            load_zone_file(path, stem)
        }))
    }

    /// A failed scan counts as changed; false would never apply changes made while the directory
    /// was briefly unreadable.
    fn changed_since(&self, last: SystemTime) -> bool {
        match self.newest_mtime() {
            Ok(Some(modified)) => modified > last,
            Ok(None) => false,

            Err(_) => true,
        }
    }

    fn describe(&self) -> String {
        format!("dir({})", self.dir.display())
    }
}

/// Already parsed zones, for tests and control-plane edits.
pub struct MemoryZoneSource {
    pub zones: Vec<Zone>,
}

impl ZoneSource for MemoryZoneSource {
    fn load(&self) -> Result<ZoneStore, String> {
        Ok(self.zones.iter().cloned().collect())
    }

    fn describe(&self) -> String {
        format!("memory({} zones)", self.zones.len())
    }
}

fn file_mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).ok().and_then(|m| m.modified().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use std::io::Write;

    /// Minimal zone with SOA, NS, and glue.
    fn write_zone(dir: &Path, name: &str, origin: &str) -> PathBuf {
        let p = dir.join(format!("{name}.zone"));
        let text = format!(
            "$ORIGIN {origin}.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n"
        );
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(text.as_bytes()).unwrap();
        p
    }

    #[test]
    /// The digest is what the file is compared with before this server writes it again.
    fn a_signed_mark_holds_only_for_the_text_it_was_made_for() {
        let marked = |text: &str| {
            let (digest, marked) = SourceDigest::of_marked(text);
            assert_eq!(digest, SourceDigest::of(text.as_bytes()));
            marked
        };
        let mut text =
            "$ORIGIN mark.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
                .to_string();
        let digest = mark_signed(&mut text);
        assert_eq!(digest, SourceDigest::of(text.as_bytes()));
        assert!(marked(&text));
        parse_zone(&text, "mark.test").unwrap();

        let edited = text.replacen("192.0.2.1", "192.0.2.2", 1);
        assert_ne!(edited, text);
        assert!(
            !marked(&edited),
            "고친 파일을 이 서버가 서명한 그대로로 봤습니다"
        );
        assert!(!marked(text.trim_end()));
        assert!(!marked(&format!("{text}; added\n")));
        let unmarked = text.lines().next().unwrap();
        assert!(!marked(&format!("{unmarked}\n")));
        assert!(!marked(""));
    }

    #[test]
    fn dir_source_loads_all_zones() {
        let scratch = ScratchDir::new();
        let dir = scratch.join("zones");
        let _ = std::fs::create_dir_all(&dir);
        write_zone(&dir, "a", "alpha.test");
        write_zone(&dir, "b", "beta.test");

        let src = DirZoneSource::new(&dir);
        let store = src.load().expect("로드");
        assert_eq!(store.len(), 2, "디렉터리의 두 영역 로드");

        let z = store.zone_for(&crate::Name::from_str("ns1.alpha.test").unwrap());
        assert!(z.is_some(), "alpha.test 영역이 ns1.alpha.test를 포함");
        let resp = store.query(
            &crate::Name::from_str("ns1.alpha.test").unwrap(),
            crate::RecordType::A,
        );
        assert!(resp.is_some());
        assert_eq!(
            resp.unwrap().rcode,
            0,
            "ns1.alpha.test A 정상 응답($ORIGIN 존중)"
        );

        let future = SystemTime::now() + std::time::Duration::from_secs(3600);
        assert!(!src.changed_since(future));
    }

    #[test]
    fn dir_source_rejects_unreadable_or_truncated_zone_sets() {
        let scratch = ScratchDir::new();
        let missing = scratch.join("missing-zones");
        let missing_source = DirZoneSource::new(&missing);
        assert!(missing_source.load().is_err());
        assert!(missing_source.changed_since(SystemTime::now()));

        let dir = scratch.join("zone-limit");
        let _ = std::fs::create_dir_all(&dir);
        write_zone(&dir, "a", "alpha.test");
        write_zone(&dir, "b", "beta.test");
        write_zone(&dir, "c", "gamma.test");
        let source = DirZoneSource::new(&dir);
        assert!(source.zone_files_with_limit(2).is_err());
    }

    #[test]
    fn file_source_with_explicit_origin() {
        let scratch = ScratchDir::new();
        let dir = scratch.join("fz");
        let _ = std::fs::create_dir_all(&dir);
        let p = write_zone(&dir, "z", "explicit.test");
        let src = FileZoneSource::new(vec![("explicit.test".to_string(), p)]);
        let store = src.load().expect("로드");
        assert_eq!(store.len(), 1);
        assert!(store
            .zones()
            .any(|z| z.origin().to_ascii_lower() == "explicit.test"));
    }

    #[test]
    fn limited_reader_rechecks_actual_bytes() {
        let dir = ScratchDir::new();
        let path = dir.join("limited-read");
        std::fs::write(&path, b"12345").unwrap();

        assert_eq!(read_file_limited(&path, 5, "test").unwrap(), b"12345");
        assert!(read_file_limited(&path, 4, "test").is_err());
    }
}
