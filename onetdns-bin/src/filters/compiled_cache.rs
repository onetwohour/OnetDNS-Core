//! The compiled engine and each list's parse result, kept on disk between builds, and the
//! fingerprint that decides when the compiled engine is reused.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use onetdns_config::{Config, LocalZoneKind};
use onetdns_filter::{EngineParts, MAX_LIST_BYTES};
use sha2::{Digest, Sha256};

use super::sources::{Kind, ListCopy};
use crate::atomic_file::atomic_write_with;

/// Bump when rule parsing changes meaning, so the compiled cache and every parsed list built by the
/// old parser are rebuilt.
const FILTER_PARSE_FORMAT: &[u8] = b"onetdns-compiled-filter-input-v4";

/// Covers everything the compiled engine is built from; the compiled cache is reused only when this
/// matches.
pub(super) fn compiled_filter_fingerprint(
    config: &Config,
    service_rules: &[String],
    lists: &[ListCopy],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    fingerprint_bytes(&mut digest, b"format", FILTER_PARSE_FORMAT);
    fingerprint_files(&mut digest, b"blocklists", &config.blocklists);
    fingerprint_files(&mut digest, b"allowlists", &config.allowlists);
    fingerprint_lists(&mut digest, lists);
    fingerprint_strings(&mut digest, b"service-rules", service_rules);
    fingerprint_strings(&mut digest, b"block-rules", &config.block_rules);
    fingerprint_strings(&mut digest, b"allow-rules", &config.allow_rules);
    fingerprint_header(&mut digest, b"rewrites", config.rewrites.len() as u64);
    for rewrite in &config.rewrites {
        fingerprint_bytes(&mut digest, b"domain", rewrite.domain.as_bytes());
        fingerprint_bytes(&mut digest, b"answer", rewrite.answer.as_bytes());
    }
    fingerprint_header(&mut digest, b"local-zones", config.local_zones.len() as u64);
    for zone in &config.local_zones {
        fingerprint_bytes(&mut digest, b"name", zone.name.as_bytes());
        let kind = match zone.kind {
            LocalZoneKind::Deny => 0,
            LocalZoneKind::Refuse => 1,
            LocalZoneKind::Static => 2,
            LocalZoneKind::Redirect => 3,
            LocalZoneKind::AlwaysNull => 4,
            LocalZoneKind::Transparent => 5,
        };
        fingerprint_bytes(&mut digest, b"kind", &[kind]);
        fingerprint_strings(&mut digest, b"records", &zone.records);
    }
    fingerprint_strings(&mut digest, b"refused-domains", &config.refused_domains);
    fingerprint_files(&mut digest, b"rpz-files", &config.rpz_files);
    digest.finalize().into()
}

fn fingerprint_header(digest: &mut Sha256, label: &[u8], count: u64) {
    digest.update((label.len() as u64).to_le_bytes());
    digest.update(label);
    digest.update(count.to_le_bytes());
}

fn fingerprint_bytes(digest: &mut Sha256, label: &[u8], bytes: &[u8]) {
    fingerprint_header(digest, label, bytes.len() as u64);
    digest.update(bytes);
}

fn fingerprint_strings(digest: &mut Sha256, label: &[u8], values: &[String]) {
    fingerprint_header(digest, label, values.len() as u64);
    for value in values {
        fingerprint_bytes(digest, b"value", value.as_bytes());
    }
}

fn fingerprint_files(digest: &mut Sha256, label: &[u8], paths: &[PathBuf]) {
    fingerprint_header(digest, label, paths.len() as u64);
    for path in paths {
        fingerprint_bytes(digest, b"path", path.to_string_lossy().as_bytes());
        fingerprint_content(digest, File::open(path));
    }
}

/// Leaves out the header of each copy: its fetch time and validators change on every refresh while
/// the rules stay the same.
fn fingerprint_lists(digest: &mut Sha256, lists: &[ListCopy]) {
    fingerprint_header(digest, b"lists", lists.len() as u64);
    for list in lists {
        let kind = match list.source.kind {
            Kind::Blocklist => b"subscription".as_slice(),
            Kind::Rpz => b"rpz-feed".as_slice(),
        };
        fingerprint_bytes(digest, kind, list.source.url.as_bytes());
        fingerprint_content(digest, list.open());
    }
}

fn fingerprint_content(digest: &mut Sha256, file: std::io::Result<impl Read>) {
    let mut content = Sha256::new();
    let copied =
        file.and_then(|file| std::io::copy(&mut file.take(MAX_LIST_BYTES + 1), &mut content));
    match copied {
        Ok(length) if length <= MAX_LIST_BYTES => {
            fingerprint_header(digest, b"content", length);
            digest.update(content.finalize());
        }
        Ok(_) => fingerprint_bytes(digest, b"content-missing", b"oversize"),
        Err(_) => fingerprint_bytes(digest, b"content-missing", b"unreadable"),
    }
}

pub(super) fn load_compiled_filter_cache(
    path: &Path,
    fingerprint: [u8; 32],
) -> Option<EngineParts> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > onetdns_filter::MAX_CACHE_BYTES as u64 {
        onetdns_core::warn!(event = "filter.cache_oversize", path = %path.display(), "Ignored the compiled filter cache because it exceeds the size limit");
        return None;
    }
    let mut file = File::open(path).ok()?;
    match onetdns_filter::read_engine_cache(&mut file, fingerprint) {
        Ok(parts) => Some(parts),
        Err(error) => {
            onetdns_core::debug!(event = "filter.cache_unusable", path = %path.display(), %error, "Compiled filter cache is unusable; reprocessing the source rules");
            None
        }
    }
}

/// Streams the engine into a new file and swaps it in, without holding the encoding in memory.
pub(super) fn save_compiled_filter_cache(
    path: &Path,
    parts: &mut EngineParts,
    fingerprint: [u8; 32],
) {
    if let Some(parent) = path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            onetdns_core::warn!(event = "filter.cache_dir_failed", path = %path.display(), %error, "Could not create the compiled filter cache directory");
            return;
        }
    }
    if let Err(error) = atomic_write_with(path, false, |file| {
        onetdns_filter::write_engine_cache(parts, fingerprint, file).map_err(std::io::Error::other)
    }) {
        onetdns_core::warn!(event = "filter.cache_save_failed", path = %path.display(), %error, "Could not save the compiled filter cache");
    }
}

/// Keeps each list file's parsed form between builds, so after one list changes only that list is
/// parsed again. An entry is named by the rules it holds; entries the last build did not use are
/// removed.
pub(super) struct ParsedListDir {
    dir: PathBuf,
    used: std::collections::HashSet<std::ffi::OsString>,
}

impl ParsedListDir {
    pub(super) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            used: std::collections::HashSet::new(),
        }
    }

    fn key(rules: &[u8; 32]) -> [u8; 32] {
        let mut digest = Sha256::new();
        fingerprint_bytes(&mut digest, b"format", FILTER_PARSE_FORMAT);
        fingerprint_bytes(&mut digest, b"rules", rules);
        digest.finalize().into()
    }

    fn entry_path(&mut self, key: &[u8; 32]) -> PathBuf {
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&key[..8]);
        let name = format!("{:016x}.parsed", u64::from_be_bytes(prefix));
        let path = self.dir.join(&name);
        self.used.insert(name.into());
        path
    }

    pub(super) fn remove_unused(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let is_entry = std::path::Path::new(&name)
                .extension()
                .is_some_and(|extension| extension == "parsed");
            if is_entry && !self.used.contains(&name) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

impl onetdns_filter::ParsedListStore for ParsedListDir {
    fn load(&mut self, rules: &[u8; 32]) -> Option<onetdns_filter::ParsedList> {
        let key = Self::key(rules);
        let path = self.entry_path(&key);
        let mut file = std::fs::File::open(&path).ok()?;
        match onetdns_filter::read_parsed_list(&mut file, key) {
            Ok(list) => Some(list),
            Err(error) => {
                onetdns_core::debug!(event = "filter.parsed_list_unusable", path = %path.display(), %error, "Stored parsed list is unusable; parsing the list again");
                None
            }
        }
    }

    fn save(&mut self, rules: &[u8; 32], list: &onetdns_filter::ParsedList) {
        let key = Self::key(rules);
        let path = self.entry_path(&key);
        if let Err(error) = std::fs::create_dir_all(&self.dir) {
            onetdns_core::warn!(event = "filter.cache_dir_failed", path = %self.dir.display(), %error, "Could not create the parsed list directory");
            return;
        }
        if let Err(error) = atomic_write_with(&path, false, |file| {
            onetdns_filter::write_parsed_list(list, key, file).map_err(std::io::Error::other)
        }) {
            onetdns_core::warn!(event = "filter.parsed_list_save_failed", path = %path.display(), %error, "Could not save a parsed list");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

    use onetdns_filter::BlockEngine;

    use crate::filters::build_filter;
    use crate::filters::sources::SourceStore;

    #[test]
    fn compiled_filter_cache_streams_atomically_and_loads() {
        let scratch = ScratchDir::new();
        let dir = scratch.join("compiled-filter-cache");
        let path = dir.join("filters.bin");
        let fingerprint = [0x5a; 32];
        let mut parts = EngineParts::default();
        parts.block.add_suffix("blocked.example");

        save_compiled_filter_cache(&path, &mut parts, fingerprint);
        let restored = load_compiled_filter_cache(&path, fingerprint).unwrap();
        assert!(restored.block.matches("child.blocked.example"));
        assert!(!restored.block.matches("allowed.example"));
        assert!(load_compiled_filter_cache(&path, [0xa5; 32]).is_none());
    }

    #[test]
    /// A damaged entry is parsed again and replaced, a changed list gets a new entry, and an entry
    /// no build uses any more is removed.
    fn parsed_lists_are_repaired_and_pruned() {
        let dir = ScratchDir::new();
        let first = dir.join("first.txt");
        let second = dir.join("second.txt");
        std::fs::write(&first, "||first.example^\n||shared.example^\n").unwrap();
        std::fs::write(&second, "||second.example^\n||shared.example^\n").unwrap();
        let config = Config {
            blocklists: vec![first.clone(), second.clone()],
            block_rules: vec!["||user.example^".to_string()],
            ..Config::default()
        };
        let store = SourceStore::offline(&dir.join("cache"));
        let build = || build_filter(&config, &store, &|| false).unwrap().engine;
        let entries = || {
            let mut entries: Vec<(PathBuf, Vec<u8>)> =
                std::fs::read_dir(dir.join("cache").join("parsed-lists"))
                    .unwrap()
                    .flatten()
                    .map(|entry| (entry.path(), std::fs::read(entry.path()).unwrap()))
                    .collect();
            entries.sort();
            entries
        };
        let client = onetdns_core::ClientInfo {
            source_ip: "127.0.0.1".parse().unwrap(),
            client_id: None,
            transport: onetdns_core::Transport::Do53Udp,
            authenticated: false,
        };
        let source_of = |engine: &BlockEngine, name: &str| {
            onetdns_core::FilterEngine::explain(
                engine,
                &onetdns_proto::Name::from_str(name).unwrap(),
                onetdns_proto::RecordType::A,
                &client,
            )
            .source
            .map(str::to_string)
        };

        build();
        let stored = entries();
        assert_eq!(stored.len(), 2);

        let mut damaged = stored[0].1.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0x40;
        std::fs::write(&stored[0].0, damaged).unwrap();
        std::fs::remove_file(dir.join("cache").join("compiled-filter.bin")).unwrap();
        let engine = build();
        assert_eq!(entries(), stored);
        assert_eq!(
            source_of(&engine, "shared.example"),
            Some(first.display().to_string())
        );
        assert_eq!(source_of(&engine, "user.example"), None);

        std::fs::write(&second, "||second.example^\n||changed.example^\n").unwrap();
        let engine = build();
        let now = entries();
        assert_eq!(now.len(), 2);
        assert_eq!(now.iter().filter(|entry| stored.contains(entry)).count(), 1);
        assert_eq!(
            source_of(&engine, "changed.example"),
            Some(second.display().to_string())
        );
        assert_eq!(
            source_of(&engine, "shared.example"),
            Some(first.display().to_string())
        );
    }
}
