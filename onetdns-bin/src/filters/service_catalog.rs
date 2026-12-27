//! Keeps the service catalog current from the public repository, so service rules change without a
//! release. A fetched catalog is saved in the blocklist cache and read again at startup.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::Uptime;
use onetdns_filter::services::{self, Catalog, MAX_CATALOG_BYTES};
use onetdns_http::HostResolver;

use super::sources::Failure;

const CATALOG_URL: &str =
    "https://raw.githubusercontent.com/onetwohour/OnetDNS-Core/main/crates/onetdns-filter/services.json";
const CACHE_FILE: &str = "services.json";
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

pub(super) fn in_use(cfg: &Config) -> bool {
    !cfg.blocked_services.is_empty()
        || cfg
            .clients
            .iter()
            .any(|client| !client.blocked_services.is_empty())
}

/// When the catalog was last fetched; a new generation fetches it once more.
#[derive(Default)]
pub(super) struct CatalogRefresh {
    fetched_at: Option<Uptime>,
    failure: Option<Failure>,
}

impl CatalogRefresh {
    fn due(&self, now: Uptime) -> bool {
        match (&self.failure, self.fetched_at) {
            (Some(failure), _) => failure.retry_due(now, Some(CHECK_INTERVAL)),
            (None, Some(at)) => now.saturating_duration_since(at) >= CHECK_INTERVAL,
            (None, None) => true,
        }
    }

    /// True when a newer catalog replaced the current one, so the filter needs a rebuild.
    pub(super) fn run_if_due(
        &mut self,
        resolver: &HostResolver,
        cache_dir: Option<&Path>,
        stop: &Arc<AtomicBool>,
    ) -> bool {
        if !self.due(Uptime::now()) {
            return false;
        }
        match fetch(resolver, cache_dir, stop) {
            Ok(newer) => {
                self.fetched_at = Some(Uptime::now());
                self.failure = None;
                newer
            }
            Err(_) if stop.load(Ordering::Relaxed) => false,
            Err(error) => {
                onetdns_core::warn!(
                    event = "filter.services_fetch_failed",
                    %error,
                    "Could not update the service catalog"
                );
                self.failure = Some(Failure::after(self.failure.take(), error));
                false
            }
        }
    }
}

/// Adopts the saved catalog when it is newer than the built-in one.
pub(crate) fn load_cache(cache_dir: Option<&Path>) {
    let Some(path) = cache_dir.map(|dir| dir.join(CACHE_FILE)) else {
        return;
    };
    let text = match std::fs::metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Ok(meta) if meta.len() > MAX_CATALOG_BYTES as u64 => {
            Err("the file is larger than a catalog can be".to_string())
        }
        _ => std::fs::read_to_string(&path).map_err(|error| error.to_string()),
    };
    if let Err(error) = text
        .and_then(|text| Catalog::parse(&text))
        .and_then(services::adopt)
    {
        onetdns_core::warn!(
            event = "filter.services_cache_invalid",
            path = %path.display(),
            %error,
            "Ignoring the saved service catalog"
        );
    }
}

/// True when a newer catalog replaced the current one.
fn fetch(
    resolver: &HostResolver,
    cache_dir: Option<&Path>,
    stop: &Arc<AtomicBool>,
) -> Result<bool, String> {
    let response = onetdns_http::get(CATALOG_URL)
        .timeout(FETCH_TIMEOUT)
        .max_body(MAX_CATALOG_BYTES as u64)
        .resolver(resolver.clone())
        .deny_private_targets()
        .stop_on(stop.clone())
        .call()
        .map_err(|error| format!("Could not download the service catalog: {error}"))?;
    if response.status != 200 {
        return Err(format!(
            "The service catalog download answered with HTTP status {}",
            response.status
        ));
    }
    let text = String::from_utf8(response.body)
        .map_err(|_| "The service catalog is not UTF-8 text".to_string())?;
    let catalog = Catalog::parse(&text)?;
    let revision = catalog.revision;
    if !services::adopt(catalog)? {
        return Ok(false);
    }
    if let Some(dir) = cache_dir {
        if let Err(error) = std::fs::create_dir_all(dir)
            .and_then(|()| crate::atomic_file::atomic_write(&dir.join(CACHE_FILE), text.as_bytes()))
        {
            onetdns_core::warn!(
                event = "filter.services_cache_failed",
                %error,
                "Could not save the service catalog; the built-in one is used after a restart"
            );
        }
    }
    onetdns_core::info!(
        event = "filter.services_updated",
        revision,
        "Updated the service catalog"
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_is_fetched_once_a_day_and_after_a_failure_sooner() {
        let resolver: HostResolver = Arc::new(|_, _| Ok(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut refresh = CatalogRefresh::default();
        assert!(refresh.due(Uptime::now()));
        assert!(!refresh.run_if_due(&resolver, None, &stop));
        assert!(refresh.failure.is_some() && refresh.due(Uptime::now()));

        let now = Uptime::now();
        refresh.failure = None;
        refresh.fetched_at = Some(now);
        assert!(!refresh.due(now));
        assert!(refresh.due(now.checked_add(CHECK_INTERVAL).unwrap()));

        stop.store(true, Ordering::Relaxed);
        refresh.fetched_at = None;
        assert!(!refresh.run_if_due(&resolver, None, &stop));
        assert!(
            refresh.failure.is_none(),
            "멈춘 다운로드를 실패로 기록했습니다"
        );
    }
}
