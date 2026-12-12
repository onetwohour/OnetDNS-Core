//! The compiled engine and each list's parse result, kept on disk between builds, and the
//! fingerprint that decides when the compiled engine is reused.

use std::path::PathBuf;

use onetdns_config::{LocalZone, LocalZoneKind, Rewrite};
use onetdns_filter::EngineParts;
use sha2::{Digest, Sha256};

use super::download::{blocklist_cache_key, CACHE_HEADER_PREFIX};
use super::SubMeta;
use crate::atomic_file::atomic_write_with;

/// Everything the compiled engine is built from.
pub(super) struct CompiledFilterInputs<'a> {
    pub(super) blocklists: &'a [PathBuf],
    pub(super) allowlists: &'a [PathBuf],
    pub(super) service_rules: &'a [String],
    pub(super) subscriptions: &'a [SubMeta],
    pub(super) subscription_cache_dir: Option<&'a std::path::Path>,
    /// Block rules from the config.
    pub(super) overlay_block: &'a [String],
    /// Allow rules from the config.
    pub(super) overlay_allow: &'a [String],
    pub(super) rewrites: &'a [Rewrite],
    pub(super) local_zones: &'a [LocalZone],
    /// Suffixes answered with REFUSED.
    pub(super) refused_domains: &'a [String],
    pub(super) rpz_files: &'a [PathBuf],
    /// Downloaded RPZ texts.
    pub(super) rpz_texts: &'a [String],
}

/// Bump when rule parsing changes meaning, so the compiled cache and every parsed list built by the
/// old parser are rebuilt.
const FILTER_PARSE_FORMAT: &[u8] = b"onetdns-compiled-filter-input-v4";

/// The compiled cache is reused only when this matches.
pub(super) fn compiled_filter_fingerprint(input: &CompiledFilterInputs<'_>) -> [u8; 32] {
    let mut digest = Sha256::new();
    fingerprint_bytes(&mut digest, b"format", FILTER_PARSE_FORMAT);
    fingerprint_files(&mut digest, b"blocklists", input.blocklists);
    fingerprint_files(&mut digest, b"allowlists", input.allowlists);
    fingerprint_strings(&mut digest, b"service-rules", input.service_rules.iter());
    fingerprint_header(
        &mut digest,
        b"subscriptions",
        input.subscriptions.len() as u64,
    );
    for meta in input.subscriptions {
        let cache_path = input
            .subscription_cache_dir
            .map(|dir| dir.join(blocklist_cache_key(&meta.url)))
            .filter(|path| path.is_file());
        if let Some(path) = cache_path {
            fingerprint_header(&mut digest, b"subscription-file", 1);
            fingerprint_file(&mut digest, &path, true);
        } else {
            fingerprint_strings(&mut digest, b"subscription-lines", meta.lines.iter());
        }
    }
    fingerprint_strings(&mut digest, b"overlay-block", input.overlay_block.iter());
    fingerprint_strings(&mut digest, b"overlay-allow", input.overlay_allow.iter());

    fingerprint_header(&mut digest, b"rewrites", input.rewrites.len() as u64);
    for rewrite in input.rewrites {
        fingerprint_bytes(&mut digest, b"domain", rewrite.domain.as_bytes());
        fingerprint_bytes(&mut digest, b"answer", rewrite.answer.as_bytes());
    }
    fingerprint_header(&mut digest, b"local-zones", input.local_zones.len() as u64);
    for zone in input.local_zones {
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
        fingerprint_strings(&mut digest, b"records", zone.records.iter());
    }
    fingerprint_strings(
        &mut digest,
        b"refused-domains",
        input.refused_domains.iter(),
    );
    fingerprint_files(&mut digest, b"rpz-files", input.rpz_files);
    fingerprint_strings(&mut digest, b"rpz-texts", input.rpz_texts.iter());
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

fn fingerprint_strings<'a>(
    digest: &mut Sha256,
    label: &[u8],
    values: impl ExactSizeIterator<Item = &'a String>,
) {
    fingerprint_header(digest, label, values.len() as u64);
    for value in values {
        fingerprint_bytes(digest, b"value", value.as_bytes());
    }
}

fn fingerprint_files(digest: &mut Sha256, label: &[u8], paths: &[PathBuf]) {
    fingerprint_header(digest, label, paths.len() as u64);
    for path in paths {
        fingerprint_file(digest, path, false);
    }
}

/// `skip_cache_header` leaves out the header of a cached subscription: it holds the fetch time and
/// validators, which change on every refresh while the rules stay the same.
fn fingerprint_file(digest: &mut Sha256, path: &std::path::Path, skip_cache_header: bool) {
    use std::io::{BufRead, Read};

    const MAX_FILTER_FILE: u64 = 128 * 1024 * 1024;
    fingerprint_bytes(digest, b"path", path.to_string_lossy().as_bytes());
    let Ok(file) = std::fs::File::open(path) else {
        fingerprint_bytes(digest, b"file-status", b"unreadable");
        return;
    };
    let mut reader = std::io::BufReader::new(file.take(MAX_FILTER_FILE + 1));
    let mut content = Sha256::new();
    let mut total = 0u64;
    let mut status = None;
    if skip_cache_header {
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(_) if line.starts_with(CACHE_HEADER_PREFIX.as_bytes()) => {}
                Ok(read) => {
                    total += read as u64;
                    content.update(&line);
                    break;
                }
                Err(_) => {
                    status = Some(b"unreadable".as_slice());
                    break;
                }
            }
        }
    }
    let mut buffer = [0u8; 64 * 1024];
    let status = status.unwrap_or_else(|| loop {
        match reader.read(&mut buffer) {
            Ok(0) if total > MAX_FILTER_FILE => break b"oversize".as_slice(),
            Ok(0) => break b"ok".as_slice(),
            Ok(read) => {
                total += read as u64;
                if total > MAX_FILTER_FILE {
                    break b"oversize".as_slice();
                }
                content.update(&buffer[..read]);
            }
            Err(_) => break b"unreadable".as_slice(),
        }
    });
    fingerprint_bytes(digest, b"file-status", status);
    if status == b"ok" {
        digest.update(total.to_le_bytes());
        digest.update(content.finalize());
    }
}

pub(super) fn load_compiled_filter_cache(
    path: &std::path::Path,
    fingerprint: [u8; 32],
) -> Option<EngineParts> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > onetdns_filter::MAX_CACHE_BYTES as u64 {
        onetdns_core::warn!(event = "filter.cache_evicted_oversize", path = %path.display(), "Deleted the compiled filter cache because it exceeded the size limit");
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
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
    path: &std::path::Path,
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
    use std::sync::Mutex;

    use onetdns_config::Config;
    use onetdns_core::MutexExt;
    use onetdns_filter::BlockEngine;

    use crate::filters::blocklists::save_blocklist_cache_text;
    use crate::filters::download::Validators;
    use crate::filters::{
        build_filter_engine_for_config, release_subscription_lines, FilterBuildInputs,
    };

    #[test]
    fn compiled_filter_cache_streams_atomically_and_loads() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "onetdns-compiled-filter-cache-{}-{unique}",
            std::process::id()
        ));
        let path = dir.join("filters.bin");
        let fingerprint = [0x5a; 32];
        let mut parts = EngineParts::default();
        parts.block.add_suffix("blocked.example");

        save_compiled_filter_cache(&path, &mut parts, fingerprint);
        let restored = load_compiled_filter_cache(&path, fingerprint).unwrap();
        assert!(restored.block.matches("child.blocked.example"));
        assert!(!restored.block.matches("allowed.example"));
        assert!(load_compiled_filter_cache(&path, [0xa5; 32]).is_none());

        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    /// A damaged entry is parsed again and replaced, a changed list gets a new entry, and an entry
    /// no build uses any more is removed.
    fn parsed_lists_are_repaired_and_pruned() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "onetdns-parsed-lists-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("first.txt");
        let second = dir.join("second.txt");
        std::fs::write(&first, "||first.example^\n||shared.example^\n").unwrap();
        std::fs::write(&second, "||second.example^\n||shared.example^\n").unwrap();
        let config = Config {
            blocklists: vec![first.clone(), second.clone()],
            ..Config::default()
        };
        let cache = dir.join("cache").join("compiled-filter.bin");
        let overlay = vec!["||user.example^".to_string()];
        let input = FilterBuildInputs {
            blocked_services: &[],
            subscriptions: &[],
            overlay_block: &overlay,
            overlay_allow: &[],
            refused_domains: &[],
            rpz_texts: &[],
            compiled_filter_cache: Some(&cache),
            subscription_cache_dir: None,
            stop: &|| false,
        };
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
        };

        build_filter_engine_for_config(&config, &input).unwrap();
        let stored = entries();
        assert_eq!(stored.len(), 2);

        let mut damaged = stored[0].1.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0x40;
        std::fs::write(&stored[0].0, damaged).unwrap();
        std::fs::remove_file(&cache).unwrap();
        let engine = build_filter_engine_for_config(&config, &input).unwrap();
        assert_eq!(entries(), stored);
        assert_eq!(
            source_of(&engine, "shared.example"),
            Some(first.display().to_string())
        );
        assert_eq!(source_of(&engine, "user.example"), None);

        std::fs::write(&second, "||second.example^\n||changed.example^\n").unwrap();
        let engine = build_filter_engine_for_config(&config, &input).unwrap();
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

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    /// A changed fingerprint would recompile the engine on every start.
    fn compiled_fingerprint_survives_releasing_subscription_lines() {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-compiled-fingerprint-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let item = SubMeta {
            url: "https://example.test/large.txt".into(),
            title: "large".into(),
            rules: 2,
            updated_unix: 42,
            lines: vec!["||ads.example^".to_string(), "||track.example^".to_string()].into(),
        };
        save_blocklist_cache_text(
            &item.url,
            item.updated_unix,
            &Validators::default(),
            &item.lines.join("\n"),
            Some(&dir),
        )
        .unwrap();
        let meta = Mutex::new(vec![item]);
        let calculate = |subscriptions: &[SubMeta]| {
            compiled_filter_fingerprint(&CompiledFilterInputs {
                blocklists: &[],
                allowlists: &[],
                service_rules: &[],
                subscriptions,
                subscription_cache_dir: Some(&dir),
                overlay_block: &[],
                overlay_allow: &[],
                rewrites: &[],
                local_zones: &[],
                refused_domains: &[],
                rpz_files: &[],
                rpz_texts: &[],
            })
        };
        let before = calculate(&meta.lock_recover());
        release_subscription_lines(&meta, &dir);
        let after = calculate(&meta.lock_recover());

        let guard = meta.lock_recover();
        assert!(guard[0].lines.is_empty());
        assert_eq!(guard[0].rules, 2);
        assert_eq!(before, after);
        let url = guard[0].url.clone();
        drop(guard);

        let validators = Validators {
            etag: Some("\"abc\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
        };
        let rules = "||ads.example^\n||track.example^";
        save_blocklist_cache_text(&url, 99, &validators, rules, Some(&dir)).unwrap();
        assert_eq!(
            calculate(&meta.lock_recover()),
            before,
            "a refresh that only moved the fetch time recompiled the engine"
        );
        save_blocklist_cache_text(&url, 99, &validators, "||ads.example^", Some(&dir)).unwrap();
        assert_ne!(calculate(&meta.lock_recover()), before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
