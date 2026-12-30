//! Where zone data comes from. The zone directory and the database backends implement one trait,
//! and every zone text ends in parse_zone, so guarding the parser guards every input path.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use onetdns_core::fs::FileStamp;

use crate::budget::{SourceZones, SOURCE_ZONES, ZONE_BYTES};
use crate::{parse_zone, Zone, ZoneStore};

pub(crate) fn read_file_limited(path: &Path, max: u64, kind: &str) -> Result<Vec<u8>, String> {
    read_file_if_any(path, max, kind)?
        .ok_or_else(|| format!("{}: there is no such file", path.display()))
}

/// None for no file. Regular files only: a device or FIFO has no real length, and opening a FIFO
/// blocks.
pub(crate) fn read_file_if_any(
    path: &Path,
    max: u64,
    kind: &str,
) -> Result<Option<Vec<u8>>, String> {
    use std::io::{Error, ErrorKind};
    let read = std::fs::metadata(path).and_then(|meta| {
        if !meta.is_file() {
            return Err(Error::other(format!("{kind} file is not a regular file")));
        }
        onetdns_core::fs::read_bytes_limited(path, max)
    });
    let shown = path.display();
    match read {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) if error.kind() == ErrorKind::FileTooLarge => {
            Err(format!("{shown}: {kind} file exceeds the size limit"))
        }
        Err(error) => Err(format!("{shown}: {error}")),
    }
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

    /// Whether `hex` writes this digest, in lower case.
    pub(crate) fn is_hex(&self, hex: &str) -> bool {
        onetdns_core::from_lower_hex_array(hex) == Some(self.0)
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

/// The zone `text` holds: `held` as it is when it was read from the same text. Every source reads
/// through this, so no source takes a zone text another would refuse. `held` must have been read
/// against the same origin.
pub(crate) fn read_source_zone(
    text: &str,
    default_origin: &str,
    held: Option<&Zone>,
) -> Result<Zone, String> {
    fits_zone_text(text)?;
    let digest = SourceDigest::of(text.as_bytes());
    if let Some(held) = held.filter(|held| held.source_digest() == Some(digest)) {
        return Ok(held.clone());
    }
    let zone = parse_zone(text, default_origin)?;
    Ok(zone.with_source_digest(digest).with_home(ZoneHome {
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
    read_zone_file_over(path, default_origin, None)
}

/// [`read_source_zone`] with the text in the file at `path`.
fn read_zone_file_over(
    path: &Path,
    default_origin: &str,
    held: Option<&Zone>,
) -> Result<Zone, String> {
    let text = read_zone_text(path)?;
    let mut zone = read_source_zone(&text, default_origin, held)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    zone.home.file = Some(path.into());
    Ok(zone)
}

/// A place zones come from, read again and again. It remembers what it gave last, so a poll that
/// finds nothing changed costs little.
pub trait ZoneSource: Send {
    /// Every zone the source has now, or None when it has the ones it gave last. Fails entirely if
    /// any zone fails: leaving that one out would make it seem to vanish. A failure leaves what the
    /// source gave last standing, so the next poll reads again.
    fn poll(&mut self) -> Result<Option<ZoneStore>, String>;

    /// Whether the source can be read at all as it is set, told without reaching it.
    fn check(&self) -> Result<(), String> {
        Ok(())
    }

    /// Names the source in messages; an error of `poll` leaves it out.
    fn describe(&self) -> String;
}

/// The zones a source gave last, each under the key the source keeps it by. Empty until a read
/// succeeds, which is not the same as a read that found no zones.
pub(crate) struct HeldZones<K>(Option<SourceZones<K>>);

impl<K> Default for HeldZones<K> {
    fn default() -> Self {
        Self(None)
    }
}

impl<K: Ord> HeldZones<K> {
    pub(crate) fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&Zone>
    where
        K: Borrow<Q>,
    {
        self.0.as_ref()?.get(key)
    }

    /// None until a read succeeds.
    pub(crate) fn len(&self) -> Option<usize> {
        self.0.as_ref().map(SourceZones::len)
    }

    /// Takes the zones a read found, and gives them unless they are the ones held already.
    pub(crate) fn replace(&mut self, read: SourceZones<K>) -> Option<ZoneStore> {
        if self.0.as_ref().is_some_and(|held| held.same_as(&read)) {
            return None;
        }
        let store = read.store();
        self.0 = Some(read);
        Some(store)
    }
}

/// What a database keeps: the text of each zone under its origin, an empty one being the root.
impl HeldZones<String> {
    pub(crate) fn read_row(&self, origin: &str, text: &str) -> Result<Zone, String> {
        let default_origin = if origin.is_empty() { "." } else { origin };
        read_source_zone(text, default_origin, self.get(origin))
            .map_err(|error| format!("Zone '{origin}': {error}"))
    }

    /// [`HeldZones::replace`] for the rows of `source`.
    pub(crate) fn replace_rows(
        &mut self,
        source: &str,
        read: SourceZones<String>,
    ) -> Option<ZoneStore> {
        let root = read.get("").is_some();
        let changed = self.replace(read);
        if root && changed.is_some() {
            onetdns_core::warn!(event = "authority.source_origin_missing", %source, "Read an entry with an empty origin as the root zone; check the source if this is unintended");
        }
        changed
    }
}

/// Reads every zone-extension file in a directory.
pub struct DirZoneSource {
    dir: PathBuf,
    /// Each file as it stood before it was read.
    stamps: BTreeMap<PathBuf, FileStamp>,
    held: HeldZones<PathBuf>,
}

impl DirZoneSource {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        DirZoneSource {
            dir: dir.into(),
            stamps: BTreeMap::new(),
            held: HeldZones::default(),
        }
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
}

impl ZoneSource for DirZoneSource {
    /// The file name without extension is the origin; a directive in the file can override it. Only
    /// files whose stamp moved are read.
    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        let mut stamps = BTreeMap::new();
        let mut read = SourceZones::default();
        for path in self.zone_files_with_limit(SOURCE_ZONES)? {
            let stamp =
                FileStamp::of(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            // Deleted since it was listed.
            if !stamp.exists() {
                continue;
            }
            let held = self.held.get(&path);
            let unchanged = held.filter(|_| {
                self.stamps
                    .get(&path)
                    .is_some_and(|earlier| stamp.unchanged_since(earlier))
            });
            let zone = match unchanged {
                Some(zone) => zone.clone(),
                None => {
                    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(".");
                    read_zone_file_over(&path, stem, held)?
                }
            };
            read.push(path.clone(), zone)?;
            stamps.insert(path, stamp);
        }
        self.stamps = stamps;
        Ok(self.held.replace(read))
    }

    fn describe(&self) -> String {
        format!("dir({})", self.dir.display())
    }
}

#[cfg(test)]
#[path = "../tests/unit/source.rs"]
mod tests;
