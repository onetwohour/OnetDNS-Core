use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use onetdns_core::fs::{open_regular, read_paid, FileStamp};
use onetdns_core::memory::Paid;

use crate::budget::{no_room, share};
use crate::{parse_zone, Zone, ZoneStore};

pub(crate) fn read_zone_file(path: &Path) -> Result<Option<Paid<Vec<u8>>>, String> {
    unless_absent(path, read_paid(path, share()))
}

fn unless_absent<T>(path: &Path, read: io::Result<T>) -> Result<Option<T>, String> {
    use std::io::ErrorKind;
    let absent = |error: &std::io::Error| error.kind() == ErrorKind::NotFound;
    match read {
        Ok(read) => Ok(Some(read)),
        Err(error)
            if absent(&error) && std::fs::symlink_metadata(path).is_err_and(|e| absent(&e)) =>
        {
            Ok(None)
        }
        Err(error) if error.kind() == ErrorKind::OutOfMemory => {
            Err(format!("{}: {}", path.display(), no_room()))
        }
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

pub fn read_zone_text(path: &Path) -> Result<Paid<String>, String> {
    let shown = path.display();
    let (bytes, share) = read_zone_file(path)?
        .ok_or_else(|| format!("{shown}: there is no such file"))?
        .into_parts();
    let text = String::from_utf8(bytes).map_err(|_| format!("{shown}: not valid UTF-8"))?;
    Ok(Paid::new(text, share))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZoneHome {
    pub source: Option<Arc<str>>,
    pub file: Option<Arc<Path>>,
    pub origin: Option<Arc<str>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDigest([u8; 32]);

impl SourceDigest {
    pub fn of(bytes: &[u8]) -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::digest(bytes).into())
    }

    pub fn of_file(path: &Path) -> Result<Option<Self>, String> {
        let read = open_regular(path).and_then(|mut file| {
            let mut hasher = sha2::Sha256::default();
            io::copy(&mut file, &mut hasher)?;
            Ok(Self(sha2::Digest::finalize(hasher).into()))
        });
        unless_absent(path, read)
    }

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

    pub(crate) fn is_hex(&self, hex: &str) -> bool {
        onetdns_core::from_lower_hex_array(hex) == Some(self.0)
    }
}

/// Ends each zone file this server signs and saves, before the SHA-256 of the text above it.
const SIGNED_MARK: &str = ";; SHA-256 of the signed zone above, as OnetDNS saved it: ";

/// As much as the standard library's `BufWriter` holds.
const WRITE_BYTES: usize = 8 * 1024;

pub(crate) struct ZoneText<W: Write> {
    out: W,
    hasher: sha2::Sha256,
    held: String,
}

impl<W: Write> ZoneText<W> {
    pub(crate) fn new(out: W) -> Self {
        Self {
            out,
            hasher: sha2::Digest::new(),
            held: String::with_capacity(WRITE_BYTES),
        }
    }

    pub(crate) fn push(&mut self, add: impl FnOnce(&mut String)) -> io::Result<()> {
        add(&mut self.held);
        if self.held.len() < WRITE_BYTES {
            return Ok(());
        }
        self.write_held()
    }

    fn write_held(&mut self) -> io::Result<()> {
        sha2::Digest::update(&mut self.hasher, &self.held);
        self.out.write_all(self.held.as_bytes())?;
        self.held.clear();
        Ok(())
    }

    /// A start reuses signatures unverified, but only from a file that still ends with this line.
    pub(crate) fn finish(mut self, signed: bool) -> io::Result<SourceDigest> {
        use sha2::Digest;
        self.write_held()?;
        if signed {
            self.held.push_str(SIGNED_MARK);
            onetdns_core::push_hex(&mut self.held, &self.hasher.clone().finalize());
            self.held.push('\n');
            self.write_held()?;
        }
        self.out.flush()?;
        Ok(SourceDigest(self.hasher.finalize().into()))
    }
}

pub(crate) fn read_source_zone(
    text: &str,
    default_origin: &str,
    held: Option<&Zone>,
) -> Result<Zone, String> {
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

pub fn load_zone_file(path: &Path, default_origin: &str) -> Result<Zone, String> {
    read_zone_file_over(path, default_origin, None)
}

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

pub trait ZoneSource: Send {
    /// One zone that fails fails the read: left out, it would seem to have vanished.
    fn poll(&mut self) -> Result<Option<ZoneStore>, String>;

    fn check(&self) -> Result<(), String> {
        Ok(())
    }

    fn describe(&self) -> String;
}

pub(crate) struct HeldZones<K>(Option<BTreeMap<K, Zone>>);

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

    pub(crate) fn len(&self) -> Option<usize> {
        self.0.as_ref().map(BTreeMap::len)
    }

    pub(crate) fn replace(&mut self, read: BTreeMap<K, Zone>) -> Option<ZoneStore> {
        let same = |held: &BTreeMap<K, Zone>| {
            held.len() == read.len()
                && (held.iter().zip(&read)).all(|(a, b)| a.0 == b.0 && a.1.same_build(b.1))
        };
        if self.0.as_ref().is_some_and(same) {
            return None;
        }
        let store = read.values().cloned().collect();
        self.0 = Some(read);
        Some(store)
    }
}

impl HeldZones<String> {
    pub(crate) fn read_row(
        &self,
        read: &mut BTreeMap<String, Zone>,
        origin: &str,
        text: &str,
    ) -> Result<(), String> {
        let zone = read_source_zone(text, origin, self.get(origin))
            .map_err(|error| format!("Zone '{origin}': {error}"))?;
        read.insert(origin.to_string(), zone);
        Ok(())
    }

    pub(crate) fn replace_rows(
        &mut self,
        source: &str,
        read: BTreeMap<String, Zone>,
    ) -> Option<ZoneStore> {
        let root = read.contains_key("");
        let changed = self.replace(read);
        if root && changed.is_some() {
            onetdns_core::warn!(event = "authority.source_origin_missing", %source, "Read an entry with an empty origin as the root zone; check the source if this is unintended");
        }
        changed
    }
}

pub struct DirZoneSource {
    dir: PathBuf,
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

    fn zone_files(&self) -> std::io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "zone")
            {
                files.push(path);
            }
        }
        Ok(files)
    }
}

impl ZoneSource for DirZoneSource {
    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        let mut stamps = BTreeMap::new();
        let mut read = BTreeMap::new();
        let files = self
            .zone_files()
            .map_err(|error| format!("{}: {error}", self.dir.display()))?;
        for path in files {
            let stamp =
                FileStamp::of(&path).map_err(|error| format!("{}: {error}", path.display()))?;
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
            read.insert(path.clone(), zone);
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
