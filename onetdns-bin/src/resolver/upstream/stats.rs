//! Saves upstream stats to a file and loads them on restart.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use onetdns_core::fs::read_text_limited;
use onetdns_core::MutexExt;

use crate::atomic_file::atomic_write;
use crate::threads::sleep_or_shutdown;

const UPSTREAM_STATS_FILE: &str = "upstream-stats.json";

const MAX_UPSTREAM_STATS_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn upstream_stats_path(
    config_path: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    Some(config_path?.parent()?.join(UPSTREAM_STATS_FILE))
}

/// So a restart does not forget which upstreams did well.
pub(crate) fn save_upstream_stats(
    path: &std::path::Path,
    reports: &[onetdns_forward::UpstreamStatReport],
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    /// Consecutive save failures; warned at powers of two.
    static CONSECUTIVE_FAILURES: AtomicU64 = AtomicU64::new(0);

    match atomic_write(path, upstream_stats_json(reports).as_bytes()) {
        Ok(()) => {
            let failures = CONSECUTIVE_FAILURES.swap(0, Ordering::Relaxed);
            if failures > 0 {
                onetdns_core::info!(
                    event = "upstream.stats_save_recovered",
                    path = %path.display(),
                    failed_attempts = failures,
                    "Saving upstream DNS server statistics works again"
                );
            }
        }
        Err(error) => {
            let failures = CONSECUTIVE_FAILURES.fetch_add(1, Ordering::Relaxed) + 1;

            if failures.is_power_of_two() {
                onetdns_core::warn!(
                    event = "upstream.stats_save_failed",
                    path = %path.display(),
                    consecutive_failures = failures,
                    %error,
                    "Could not save upstream DNS server statistics to file"
                );
            }
        }
    }
}

/// The file format. A reader skips names it does not know and reads a missing one as zero or
/// empty, so a release adds fields without changing the format.
pub(crate) fn upstream_stats_json(reports: &[onetdns_forward::UpstreamStatReport]) -> String {
    let items: Vec<String> = reports
        .iter()
        .map(|r| {
            format!(
                "{{\"label\":{},\"key\":{},\"queries\":{},\"ok\":{},\"fail\":{},\"ewma_ms\":{:.1}}}",
                onetdns_core::json::escape(&r.label),
                onetdns_core::json::escape(&r.key),
                r.queries,
                r.ok,
                r.fail,
                r.ewma_ms
            )
        })
        .collect();
    format!("{{\"reports\":[{}]}}", items.join(","))
}

pub(crate) enum UpstreamStatsError {
    Json(String),
    /// Names the malformed value.
    Malformed(String),
}

impl std::fmt::Display for UpstreamStatsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamStatsError::Json(error) => write!(f, "not valid JSON: {error}"),
            UpstreamStatsError::Malformed(value) => write!(f, "{value} is malformed"),
        }
    }
}

/// Rejects the whole text when a value it knows is malformed.
pub(crate) fn parse_upstream_stats(
    text: &str,
) -> Result<Vec<onetdns_forward::UpstreamStatReport>, UpstreamStatsError> {
    use onetdns_core::json::Json;
    let json = onetdns_core::json::parse(text).map_err(UpstreamStatsError::Json)?;
    if !matches!(json, Json::Obj(_)) {
        return Err(UpstreamStatsError::Malformed("the top-level value".into()));
    }
    let Some(reports) = json.get("reports") else {
        return Ok(Vec::new());
    };
    let reports = reports
        .as_array()
        .ok_or_else(|| UpstreamStatsError::Malformed("reports".into()))?;
    reports
        .iter()
        .enumerate()
        .map(|(index, report)| {
            if !matches!(report, Json::Obj(_)) {
                return Err(UpstreamStatsError::Malformed(format!("reports[{index}]")));
            }
            let malformed =
                |key: &str| UpstreamStatsError::Malformed(format!("reports[{index}].{key}"));
            let count = |key| {
                report
                    .get(key)
                    .map_or(Some(0), Json::as_u64)
                    .ok_or_else(|| malformed(key))
            };
            let text = |key| {
                report
                    .get(key)
                    .map_or(Some(""), Json::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| malformed(key))
            };
            Ok(onetdns_forward::UpstreamStatReport {
                label: text("label")?,
                key: text("key")?,
                queries: count("queries")?,
                ok: count("ok")?,
                fail: count("fail")?,
                ewma_ms: report
                    .get("ewma_ms")
                    .map_or(Some(0.0), Json::as_num)
                    .filter(|ms| ms.is_finite() && *ms >= 0.0)
                    .ok_or_else(|| malformed("ewma_ms"))?,
            })
        })
        .collect()
}

/// What `now` counted beyond `since`: what a predecessor observed after this process read the saved
/// statistics.
pub(crate) fn observed_since(
    now: Vec<onetdns_forward::UpstreamStatReport>,
    since: &[onetdns_forward::UpstreamStatReport],
) -> Vec<onetdns_forward::UpstreamStatReport> {
    now.into_iter()
        .map(|mut report| {
            if let Some(seen) = since.iter().find(|seen| seen.key == report.key) {
                report.queries = report.queries.saturating_sub(seen.queries);
                report.ok = report.ok.saturating_sub(seen.ok);
                report.fail = report.fail.saturating_sub(seen.fail);
            }
            report
        })
        .collect()
}

pub(crate) fn load_upstream_stats(
    path: &std::path::Path,
) -> Vec<onetdns_forward::UpstreamStatReport> {
    let text = match read_text_limited(path, MAX_UPSTREAM_STATS_BYTES) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return vec![],
        Err(error) => {
            onetdns_core::warn!(
                event = "upstream.stats_load_failed",
                path = %path.display(),
                %error,
                "Could not read the upstream DNS server statistics file; starting fresh for this run"
            );
            return vec![];
        }
    };
    match parse_upstream_stats(&text) {
        Ok(reports) => reports,
        Err(UpstreamStatsError::Json(error)) => {
            onetdns_core::warn!(
                event = "upstream.stats_parse_failed",
                path = %path.display(),
                %error,
                "Upstream DNS server statistics file is corrupted; starting fresh for this run"
            );
            vec![]
        }
        Err(UpstreamStatsError::Malformed(value)) => {
            onetdns_core::warn!(
                event = "upstream.stats_format_invalid",
                path = %path.display(),
                value,
                "Upstream DNS server statistics file has a malformed value; starting fresh"
            );
            vec![]
        }
    }
}

/// Spawned even without a forwarding path: a later hot apply may build a forwarding resolver whose
/// stats land in this slot. Waits `persist_flush_secs` of the live config, so a changed value
/// applies from the next wait. Writes once more on shutdown.
pub(crate) fn spawn_flush(
    path: std::path::PathBuf,
    stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
    runtime_cfg: Arc<onetdns_core::SnapshotCell<onetdns_config::Config>>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("upstream-stats-flush".into())
        .spawn(move || loop {
            let flush_secs = runtime_cfg.load().persist_flush_secs.max(1);
            let stop = sleep_or_shutdown(flush_secs, &shutdown);
            let snapshot = stats.lock_recover().as_ref().map(|h| h.snapshot());
            if let Some(reports) = snapshot {
                save_upstream_stats(&path, &reports);
            }
            if stop {
                break;
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    fn upstream_stats_persist_roundtrip() {
        let dir = ScratchDir::new();
        let path = dir.join(UPSTREAM_STATS_FILE);
        let reports = vec![onetdns_forward::UpstreamStatReport {
            label: "tls://dns.example".to_string(),
            key: "tls://dns.example 192.0.2.1:853".to_string(),
            queries: 42,
            ok: 40,
            fail: 2,
            ewma_ms: 12.3,
        }];
        save_upstream_stats(&path, &reports);
        let loaded = load_upstream_stats(&path);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].label, "tls://dns.example");
        assert_eq!(loaded[0].key, "tls://dns.example 192.0.2.1:853");
        assert_eq!(loaded[0].queries, 42);
        assert_eq!(loaded[0].ok, 40);
        assert_eq!(loaded[0].fail, 2);
        assert!((loaded[0].ewma_ms - 12.3).abs() < 0.05);

        assert!(load_upstream_stats(&dir.join("없는파일.json")).is_empty());
    }

    #[test]
    /// What a later release adds and an earlier one lacks: a reader skips names it does not know
    /// and reads missing ones as zero or empty, and refuses the whole file for a malformed value.
    fn upstream_stats_read_names_they_do_not_know_and_misses() {
        let current = r#"{"reports":[{"label":"x","queries":3,"ok":2,"fail":1,"ewma_ms":4.5}]}"#;
        let read = |text: &str| match parse_upstream_stats(text) {
            Ok(reports) => reports
                .into_iter()
                .map(|r| (r.label, r.queries, r.ok, r.fail, r.ewma_ms))
                .collect::<Vec<_>>(),
            Err(error) => panic!("{text}: {error}"),
        };
        let full = vec![("x".to_string(), 3, 2, 1, 4.5)];
        assert_eq!(read(current), full);
        assert_eq!(
            read(&current.replace(r#"{"label""#, r#"{"new":[1],"label""#)),
            full
        );
        assert_eq!(
            read(&current.replace(r#"{"reports""#, r#"{"new":{},"reports""#)),
            full
        );
        assert_eq!(
            read(&current.replace(r#","ewma_ms":4.5"#, "")),
            [("x".to_string(), 3, 2, 1, 0.0)]
        );
        assert!(read("{}").is_empty());

        for malformed in [
            "[]".to_string(),
            current.replace(r#""queries":3"#, r#""queries":"3""#),
            current.replace(r#""queries":3"#, r#""queries":-3"#),
            current.replace("4.5", "-4.5"),
            current.replace(r#""label":"x""#, r#""label":1"#),
            current.replace("[{", "[1,{"),
            current
                .replace(r#""reports":["#, r#""reports":{"a":["#)
                .replace("}]}", "}]}}"),
        ] {
            assert!(parse_upstream_stats(&malformed).is_err(), "{malformed}");
        }
    }
}
