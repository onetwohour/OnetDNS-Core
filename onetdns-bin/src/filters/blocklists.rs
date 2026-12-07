//! Subscribed blocklists: downloading each one, asking whether the saved copy is still current, and
//! starting from the saved copies when downloads fail.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::fs::read_text_limited;
use onetdns_core::unix_now;

use super::download::{
    blocklist_cache_key, looks_like_error_document, split_cache_header, Validators,
    BLOCKLIST_MAX_RESPONSE, BLOCKLIST_URL_LINE, UPDATED_LINE,
};
use super::SubMeta;
use crate::atomic_file::atomic_write_with;
use crate::http;

fn parse_list_title(body: &str) -> String {
    for raw in body.lines().take(64) {
        let t = raw.trim();
        let stripped = t
            .strip_prefix('!')
            .or_else(|| t.strip_prefix('#'))
            .map(str::trim);
        if let Some(rest) = stripped {
            if let Some(v) = rest
                .strip_prefix("Title:")
                .or_else(|| rest.strip_prefix("title:"))
            {
                let v = v.trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    String::new()
}

fn count_list_rules(body: &str) -> usize {
    body.lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('!') && !t.starts_with('#')
        })
        .count()
}

/// `stop` is the generation's shutdown flag: a download in progress when it ends is abandoned
/// rather than holding up the shutdown.
pub(crate) fn fetch_blocklist(
    url: &str,
    resolver: &http::HostResolver,
    cache_dir: Option<&std::path::Path>,
    stop: &Arc<AtomicBool>,
) -> Result<SubMeta, String> {
    let cache_path = cache_dir.map(|dir| dir.join(blocklist_cache_key(url)));
    let validators = cache_path
        .as_deref()
        .map(|path| Validators::read(path, &format!("{BLOCKLIST_URL_LINE}{url}")))
        .unwrap_or_default();
    let resp = validators
        .apply(http::get(url))
        .timeout(Duration::from_secs(120))
        .max_response(BLOCKLIST_MAX_RESPONSE)
        .resolver(resolver.clone())
        .deny_private_targets()
        .stop_on(stop.clone())
        .call()
        .map_err(|error| format!("Could not download the blocklist: {error}"))?;
    if resp.status == 304 && !validators.is_empty() {
        let path = cache_path.ok_or("The server reported no change but no copy is cached")?;
        return reuse_cached_blocklist(url, &path, validators.refreshed(&resp), cache_dir);
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "Blocklist server returned an error status: {}",
            resp.status
        ));
    }
    let validators = Validators::from_response(&resp);
    let body = resp
        .into_string()
        .map_err(|error| format!("Could not read the blocklist response: {error}"))?;
    if body.trim().is_empty() || looks_like_error_document(&body) {
        return Err("Blocklist body is empty or an HTML error page".to_string());
    }
    let rules = count_list_rules(&body);
    if rules == 0 {
        return Err("Blocklist has no valid rules".to_string());
    }
    onetdns_core::debug!(event = "filter.subscription_downloaded", %url, lines = rules, "Downloaded blocklist");
    let updated_unix = unix_now();
    save_blocklist_cache_text(url, updated_unix, &validators, &body, cache_dir)?;

    let lines: Vec<String> = if cache_dir.is_some() {
        Vec::new()
    } else {
        body.lines().map(str::to_string).collect()
    };
    Ok(SubMeta {
        url: url.to_string(),
        title: parse_list_title(&body),
        rules,
        updated_unix,
        lines: lines.into(),
    })
}

/// The cached copy is still current: refreshes its time and validators and reads it again.
fn reuse_cached_blocklist(
    url: &str,
    path: &std::path::Path,
    validators: Validators,
    cache_dir: Option<&std::path::Path>,
) -> Result<SubMeta, String> {
    let text = read_text_limited(path, BLOCKLIST_MAX_RESPONSE)
        .map_err(|error| format!("Could not read the cached blocklist: {error}"))?;
    let (_, body) = split_cache_header(&text);
    let rules = count_list_rules(body);
    if rules == 0 {
        return Err("The cached blocklist has no valid rules".to_string());
    }
    onetdns_core::debug!(event = "filter.subscription_not_modified", %url, lines = rules, "Blocklist has not changed");
    let updated_unix = unix_now();
    save_blocklist_cache_text(url, updated_unix, &validators, body, cache_dir)?;
    Ok(SubMeta {
        url: url.to_string(),
        title: parse_list_title(body),
        rules,
        updated_unix,
        lines: Vec::new().into(),
    })
}

pub(super) fn save_blocklist_cache_text(
    url: &str,
    updated_unix: u64,
    validators: &Validators,
    text: &str,
    dir: Option<&std::path::Path>,
) -> Result<(), String> {
    let Some(dir) = dir else {
        return Ok(());
    };
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("Could not create the blocklist cache directory: {e}"))?;
    let path = dir.join(blocklist_cache_key(url));
    let mut header = format!("{BLOCKLIST_URL_LINE}{url}\n{UPDATED_LINE}{updated_unix}\n");
    validators.write_header(&mut header);
    // Streamed: a list can be tens of megabytes, and a second copy of it would double the peak.
    atomic_write_with(&path, false, |file| {
        use std::io::Write;
        let mut out = std::io::BufWriter::new(file);
        out.write_all(header.as_bytes())?;
        for line in text.lines() {
            out.write_all(line.as_bytes())?;
            out.write_all(b"\n")?;
        }
        out.flush()
    })
    .map_err(|e| format!("Could not save the blocklist cache ({url}): {e}"))
}

/// Lets the server start with the last lists when downloads fail.
pub(crate) fn load_blocklist_cache(urls: &[String], dir: Option<&std::path::Path>) -> Vec<SubMeta> {
    let Some(dir) = dir else {
        return Vec::new();
    };
    urls.iter()
        .filter_map(|url| {
            let text =
                read_text_limited(&dir.join(blocklist_cache_key(url)), BLOCKLIST_MAX_RESPONSE)
                    .ok()?;
            let (header, body) = split_cache_header(&text);
            if header.first()?.strip_prefix(BLOCKLIST_URL_LINE)? != url {
                return None;
            }
            let updated_unix = header.get(1)?.strip_prefix(UPDATED_LINE)?.parse().ok()?;
            let rules = count_list_rules(body);
            let title = parse_list_title(body);

            (rules > 0).then(|| SubMeta {
                url: url.clone(),
                title,
                rules,
                updated_unix,
                lines: Vec::new().into(),
            })
        })
        .collect()
}

/// `None` when `stop` was set before every list was fetched; nothing from the partial run is used.
pub(crate) fn fetch_blocklists_meta(
    urls: &[String],
    resolver: &http::HostResolver,
    previous: &[SubMeta],
    cache_dir: Option<&std::path::Path>,
    stop: &Arc<AtomicBool>,
) -> Option<Vec<SubMeta>> {
    let previous_by_url: std::collections::HashMap<&str, &SubMeta> = previous
        .iter()
        .map(|item| (item.url.as_str(), item))
        .collect();
    let mut meta = Vec::new();
    for url in urls {
        let fetched = fetch_blocklist(url, resolver, cache_dir, stop);
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        match fetched {
            Ok(item) => meta.push(item),
            Err(error) => {
                if let Some(old) = previous_by_url.get(url.as_str()) {
                    onetdns_core::warn!(event = "filter.subscription_refresh_failed_kept", %url, %error, retained_rules = old.rules, "Could not update blocklist; keeping the previous list");
                    meta.push((*old).clone());
                } else {
                    onetdns_core::warn!(event = "filter.subscription_refresh_failed", %url, %error, "Could not update blocklist");
                    meta.push(SubMeta::unavailable(url));
                }
            }
        }
    }
    Some(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_cache_restores_title_from_content() {
        let dir = std::env::temp_dir().join(format!("onetdns-blcache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let url = "https://example.test/list.txt".to_string();
        let item = SubMeta {
            url: url.clone(),
            title: "예시 차단 목록".to_string(),
            rules: 2,
            updated_unix: 12345,
            lines: vec![
                "! Title: 예시 차단 목록".to_string(),
                "||ads.example.com^".to_string(),
                "||track.example.net^".to_string(),
            ]
            .into(),
        };
        save_blocklist_cache_text(
            &item.url,
            item.updated_unix,
            &Validators::default(),
            &item.lines.join("\n"),
            Some(&dir),
        )
        .expect("cache 저장");
        let loaded = load_blocklist_cache(std::slice::from_ref(&url), Some(&dir));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded.len(), 1);

        assert_eq!(loaded[0].title, "예시 차단 목록");
        assert_eq!(loaded[0].rules, 2);
        assert_eq!(loaded[0].updated_unix, 12345);

        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(blocklist_cache_key(&url)),
            format!("# onetdns-url:{url}\n||ads.example.com^\n"),
        )
        .unwrap();
        assert!(load_blocklist_cache(std::slice::from_ref(&url), Some(&dir)).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// The validators are what turn an unchanged list into a 304; the list itself must still load.
    fn cached_validators_are_sent_back_and_the_list_still_loads() {
        let dir = std::env::temp_dir().join(format!("onetdns-validators-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let url = "https://example.test/list.txt".to_string();
        let validators = Validators {
            etag: Some("W/\"1f\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
        };
        save_blocklist_cache_text(&url, 7, &validators, "||ads.example^", Some(&dir)).unwrap();
        let path = dir.join(blocklist_cache_key(&url));

        assert_eq!(
            Validators::read(&path, &format!("{BLOCKLIST_URL_LINE}{url}")),
            validators
        );
        assert!(
            Validators::read(&path, "# onetdns-url:https://other.example/").is_empty(),
            "a file saved for another URL has no validators to offer"
        );
        let loaded = load_blocklist_cache(std::slice::from_ref(&url), Some(&dir));
        assert_eq!((loaded[0].rules, loaded[0].updated_unix), (1, 7));

        let not_modified = http::Resp {
            status: 304,
            headers: vec![("ETag".to_string(), "W/\"20\"".to_string())],
            body: Vec::new(),
        };
        let reused = reuse_cached_blocklist(
            &url,
            &path,
            validators.clone().refreshed(&not_modified),
            Some(&dir),
        )
        .unwrap();
        assert_eq!(reused.rules, 1);
        let refreshed = Validators::read(&path, &format!("{BLOCKLIST_URL_LINE}{url}"));
        assert_eq!(refreshed.etag.as_deref(), Some("W/\"20\""));
        assert_eq!(refreshed.last_modified, validators.last_modified);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
