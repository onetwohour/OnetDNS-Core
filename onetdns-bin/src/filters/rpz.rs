//! Subscribed RPZ zones: downloading each one, keeping a copy on disk, and carrying the kept texts
//! over to a new URL list.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::fs::read_text_limited;
use onetdns_core::unix_now;

use super::download::{
    blocklist_cache_key, looks_like_error_document, split_cache_header, Validators,
    BLOCKLIST_MAX_RESPONSE, RPZ_URL_LINE, UPDATED_LINE,
};
use crate::atomic_file::atomic_write;

fn likely_rpz_rule_count(body: &str) -> usize {
    body.lines()
        .filter(|raw| {
            let line = raw.trim();
            if line.is_empty()
                || line.starts_with(';')
                || line.starts_with('$')
                || line.starts_with('@')
            {
                return false;
            }
            line.split_whitespace().any(|token| {
                matches!(
                    token.to_ascii_uppercase().as_str(),
                    "CNAME" | "A" | "AAAA" | "PTR" | "TXT"
                )
            })
        })
        .count()
}

enum RpzFetch {
    Body(String, Validators),
    NotModified(Validators),
}

fn rpz_cache_key(url: &str) -> String {
    format!("{}.rpz", blocklist_cache_key(url).trim_end_matches(".list"))
}

fn save_rpz_cache(
    url: &str,
    validators: &Validators,
    body: &str,
    dir: Option<&std::path::Path>,
) -> Result<(), String> {
    let Some(dir) = dir else {
        return Ok(());
    };
    std::fs::create_dir_all(dir)
        .map_err(|error| format!("Could not create the RPZ cache directory: {error}"))?;
    let mut cached = format!("{RPZ_URL_LINE}{url}\n{UPDATED_LINE}{}\n", unix_now());
    validators.write_header(&mut cached);
    cached.push_str(body);
    if !cached.ends_with('\n') {
        cached.push('\n');
    }
    atomic_write(&dir.join(rpz_cache_key(url)), cached.as_bytes())
        .map_err(|error| format!("Could not save the RPZ cache ({url}): {error}"))
}

pub(crate) fn load_rpz_cache(urls: &[String], dir: Option<&std::path::Path>) -> Vec<String> {
    let Some(dir) = dir else {
        return vec![String::new(); urls.len()];
    };
    urls.iter()
        .map(|url| {
            let Ok(text) = read_text_limited(&dir.join(rpz_cache_key(url)), BLOCKLIST_MAX_RESPONSE)
            else {
                return String::new();
            };
            let (header, rest) = split_cache_header(&text);
            let stored_url = header
                .first()
                .and_then(|line| line.strip_prefix(RPZ_URL_LINE));
            if stored_url != Some(url.as_str()) {
                return String::new();
            }
            let updated = header
                .get(1)
                .and_then(|line| line.strip_prefix(UPDATED_LINE))
                .and_then(|value| value.parse::<u64>().ok());
            if updated.is_none() {
                return String::new();
            }
            let body = rest.lines().collect::<Vec<_>>().join("\n");
            if body.trim().is_empty()
                || looks_like_error_document(&body)
                || likely_rpz_rule_count(&body) == 0
            {
                String::new()
            } else {
                body
            }
        })
        .collect()
}

/// Pairs the kept RPZ texts with the new URL list by URL, one per URL and empty for a URL never
/// fetched. Pairing by position would give a failed URL the rules of the list that moved into
/// its slot after a removal.
pub(crate) fn rpz_texts_by_url(
    old_urls: &[String],
    old_texts: &[String],
    urls: &[String],
) -> Vec<String> {
    urls.iter()
        .map(|url| {
            old_urls
                .iter()
                .position(|old| old == url)
                .and_then(|index| old_texts.get(index))
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

/// `None` when `stop` was set before every URL was fetched.
pub(crate) fn fetch_rpz_texts(
    urls: &[String],
    resolver: &onetdns_http::HostResolver,
    previous: &[String],
    cache_dir: Option<&std::path::Path>,
    stop: &Arc<AtomicBool>,
) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(urls.len());
    for (index, url) in urls.iter().enumerate() {
        let previous_text = previous.get(index).filter(|text| !text.is_empty());
        // Without the previous rules in memory a 304 would leave nothing to use.
        let validators = match (cache_dir, previous_text) {
            (Some(dir), Some(_)) => Validators::read(
                &dir.join(rpz_cache_key(url)),
                &format!("{RPZ_URL_LINE}{url}"),
            ),
            _ => Validators::default(),
        };
        let fetched = validators
            .apply(onetdns_http::get(url))
            .timeout(Duration::from_secs(120))
            .max_response(BLOCKLIST_MAX_RESPONSE)
            .resolver(resolver.clone())
            .deny_private_targets()
            .stop_on(stop.clone())
            .call()
            .and_then(|resp| {
                if resp.status == 304 && !validators.is_empty() {
                    return Ok(RpzFetch::NotModified(validators.clone().refreshed(&resp)));
                }
                if !(200..300).contains(&resp.status) {
                    return Err(onetdns_http::HttpError::Protocol(format!(
                        "HTTP status {}",
                        resp.status
                    )));
                }
                let validators = Validators::from_response(&resp);
                Ok(RpzFetch::Body(resp.into_string()?, validators))
            });
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        match fetched {
            Ok(RpzFetch::NotModified(validators)) => {
                let old = previous_text.cloned().unwrap_or_default();
                onetdns_core::debug!(event = "filter.rpz_not_modified", %url, "RPZ rules have not changed");
                if let Err(error) = save_rpz_cache(url, &validators, &old, cache_dir) {
                    onetdns_core::warn!(event = "filter.rpz_cache_save_failed", %url, %error, "Could not save the RPZ cache file");
                }
                out.push(old);
            }
            Ok(RpzFetch::Body(body, validators))
                if !body.trim().is_empty()
                    && !looks_like_error_document(&body)
                    && likely_rpz_rule_count(&body) > 0 =>
            {
                onetdns_core::debug!(event = "filter.rpz_downloaded", %url, bytes = body.len(), "Downloaded RPZ rules");
                if let Err(error) = save_rpz_cache(url, &validators, &body, cache_dir) {
                    onetdns_core::warn!(event = "filter.rpz_cache_save_failed", %url, %error, "Could not save the RPZ cache file");
                }
                out.push(body);
            }
            Ok(_) => {
                if let Some(old) = previous.get(index) {
                    onetdns_core::warn!(event = "filter.rpz_empty_kept", %url, "Downloaded RPZ data has no usable rules; keeping the previous rules");
                    out.push(old.clone());
                } else {
                    onetdns_core::warn!(event = "filter.rpz_empty", %url, "Downloaded RPZ data has no usable rules");
                    out.push(String::new());
                }
            }
            Err(error) => {
                if let Some(old) = previous.get(index) {
                    onetdns_core::warn!(event = "filter.rpz_refresh_failed_kept", %url, %error, "Could not update RPZ rules; keeping the previous rules");
                    out.push(old.clone());
                } else {
                    onetdns_core::warn!(event = "filter.rpz_download_failed", %url, %error, "Could not download RPZ rules");
                    out.push(String::new());
                }
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpz_texts_follow_their_url_after_removal() {
        let old_urls = vec!["https://a/".to_string(), "https://b/".to_string()];
        let old_texts = vec!["A".to_string(), "B".to_string()];
        assert_eq!(
            rpz_texts_by_url(&old_urls, &old_texts, &["https://b/".to_string()]),
            vec!["B".to_string()]
        );
        assert_eq!(
            rpz_texts_by_url(&old_urls, &old_texts, &["https://c/".to_string()]),
            vec![String::new()]
        );
        assert!(rpz_texts_by_url(&old_urls, &old_texts, &[]).is_empty());
    }

    #[test]
    fn rpz_cache_requires_the_complete_current_header() {
        let dir = std::env::temp_dir().join(format!("onetdns-rpzcache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let url = "https://example.test/policy.rpz".to_string();
        let validators = Validators {
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
        };
        save_rpz_cache(&url, &validators, "bad.example CNAME .\n", Some(&dir)).unwrap();
        let loaded = load_rpz_cache(std::slice::from_ref(&url), Some(&dir));
        assert!(loaded[0].contains("bad.example"));
        assert!(
            !loaded[0].contains("onetdns-"),
            "the header must not reach the RPZ parser: {}",
            loaded[0]
        );

        std::fs::write(
            dir.join(rpz_cache_key(&url)),
            format!("# onetdns-rpz-url:{url}\nbad.example CNAME .\n"),
        )
        .unwrap();
        assert!(load_rpz_cache(std::slice::from_ref(&url), Some(&dir))[0].is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
