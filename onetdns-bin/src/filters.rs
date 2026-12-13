//! Downloads and caches blocklists and compiles them with the config into the filter engine.

mod blocklists;
mod build;
mod compiled_cache;
mod config_rules;
mod download;
mod edits;
mod rpz;
/// Blocking engine state for one generation, and list refresh jobs.
pub(crate) mod runtime;
pub(crate) mod service_catalog;

pub(crate) use blocklists::{fetch_blocklist, fetch_blocklists_meta, load_blocklist_cache};
pub(crate) use build::{
    build_filter_engine_for_config, service_blocking_paused, validate_filter_config,
    FilterBuildInputs,
};
pub(crate) use edits::{mutate_user_rule, persist_subscription_state};
pub(crate) use rpz::{fetch_rpz_texts, load_rpz_cache, rpz_texts_by_url};

use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::MutexExt;

use download::blocklist_cache_key;

#[derive(Clone)]
/// One downloaded blocklist.
pub(crate) struct SubMeta {
    pub(crate) url: String,
    pub(crate) title: String,
    pub(crate) rules: usize,
    pub(crate) updated_unix: u64,

    /// Raw rule lines, dropped once the engine is compiled and the list is on disk.
    lines: Arc<[String]>,
}

impl SubMeta {
    /// A list with no rules because it has not been downloaded.
    pub(crate) fn unavailable(url: &str) -> Self {
        Self {
            url: url.to_string(),
            title: String::new(),
            rules: 0,
            updated_unix: 0,
            lines: Vec::new().into(),
        }
    }
}

/// Drops the raw lines of lists saved on disk; the compiled engine no longer needs them.
pub(crate) fn release_subscription_lines(meta: &Mutex<Vec<SubMeta>>, cache_dir: &std::path::Path) {
    for item in meta.lock_recover().iter_mut() {
        if cache_dir.join(blocklist_cache_key(&item.url)).is_file() {
            item.lines = Vec::new().into();
        }
    }
}

/// How often the refresh threads wake to notice a changed list before the period ends.
pub(crate) const LIST_REFRESH_TICK_SECS: u64 = 5;

/// A schedule boundary is noticed up to this late.
pub(crate) const SERVICE_SCHEDULE_TICK_SECS: u64 = 20;

/// Startup and reload both use this, so the presets read back the same after a reload.
pub(crate) fn preset_list_urls(cfg: &Config) -> Vec<String> {
    let mut urls = Vec::new();
    if cfg.safe_browsing {
        urls.extend(
            onetdns_filter::presets::SAFE_BROWSING_LISTS
                .iter()
                .map(|value| value.to_string()),
        );
    }
    if cfg.parental_control {
        urls.extend(
            onetdns_filter::presets::PARENTAL_LISTS
                .iter()
                .map(|value| value.to_string()),
        );
    }
    urls.sort();
    urls.dedup();
    urls
}

pub(crate) const LIST_REFRESH_BUSY: &str = "A blocklist update is already running";
pub(crate) const LIST_REFRESH_STOPPED: &str = onetdns_http::STOPPED;

pub(crate) fn try_list_refresh_lock(
    lock: &Mutex<()>,
) -> Result<std::sync::MutexGuard<'_, ()>, String> {
    match lock.try_lock() {
        Ok(guard) => Ok(guard),
        Err(std::sync::TryLockError::Poisoned(error)) => Ok(error.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => Err(LIST_REFRESH_BUSY.to_string()),
    }
}

/// The setting that turns this preset on, so the dashboard can point to it.
pub(crate) fn preset_list_kind(url: &str) -> &'static str {
    if onetdns_filter::presets::PARENTAL_LISTS.contains(&url) {
        "parental_control"
    } else {
        "safe_browsing"
    }
}

/// Enabled lists, then presets, without duplicates and in order.
pub(crate) fn active_subscription_urls(
    urls: &[String],
    disabled: &[String],
    presets: &[String],
) -> Vec<String> {
    let disabled: std::collections::HashSet<&str> = disabled.iter().map(String::as_str).collect();
    let mut seen = std::collections::HashSet::new();
    urls.iter()
        .filter(|url| !disabled.contains(url.as_str()))
        .chain(presets)
        .filter(|url| seen.insert(url.as_str()))
        .cloned()
        .collect()
}

/// The entries of `meta` whose list is in `active`, in their order.
pub(crate) fn active_subscription_meta(meta: &[SubMeta], active: &[String]) -> Vec<SubMeta> {
    let active: std::collections::HashSet<&str> = active.iter().map(String::as_str).collect();
    meta.iter()
        .filter(|item| active.contains(item.url.as_str()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_subscription_urls_are_unique_and_keep_order() {
        let urls = vec![
            "https://big.oisd.nl".to_string(),
            "https://big.oisd.nl".to_string(),
            "https://example.test/list.txt".to_string(),
        ];
        let disabled = vec!["https://example.test/list.txt".to_string()];
        let presets = vec![
            "https://big.oisd.nl".to_string(),
            "https://preset.test/list.txt".to_string(),
        ];
        assert_eq!(
            active_subscription_urls(&urls, &disabled, &presets),
            vec![
                "https://big.oisd.nl".to_string(),
                "https://preset.test/list.txt".to_string(),
            ]
        );
    }

    #[test]
    fn only_active_lists_keep_their_meta() {
        let meta: Vec<SubMeta> = ["a", "b", "c"]
            .into_iter()
            .map(SubMeta::unavailable)
            .collect();
        let active = ["c".to_string(), "a".to_string(), "x".to_string()];
        let kept: Vec<String> = active_subscription_meta(&meta, &active)
            .into_iter()
            .map(|item| item.url)
            .collect();
        assert_eq!(kept, ["a", "c"]);
    }
}
