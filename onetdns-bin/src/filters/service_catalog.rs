use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::memory::Buffer;
use onetdns_core::signal::Signal;
use onetdns_core::Uptime;
use onetdns_filter::services::{self, Catalog};
use onetdns_http::{HostResolver, HttpError};

use super::sources::Failure;

const CATALOG_URL: &str =
    "https://raw.githubusercontent.com/onetwohour/OnetDNS-Core/main/crates/onetdns-filter/services.json";
const CACHE_FILE: &str = "services.json";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

pub(super) fn in_use(cfg: &Config) -> bool {
    !cfg.blocked_services.is_empty()
        || cfg
            .clients
            .iter()
            .any(|client| !client.blocked_services.is_empty())
}

#[derive(Default)]
pub(super) struct CatalogRefresh {
    fetched_at: Option<Uptime>,
    failure: Option<Failure>,
}

impl CatalogRefresh {
    pub(super) fn due(&self, now: Uptime) -> bool {
        match (&self.failure, self.fetched_at) {
            (Some(failure), _) => failure.retry_due(now, Some(CHECK_INTERVAL)),
            (None, Some(at)) => now.saturating_duration_since(at) >= CHECK_INTERVAL,
            (None, None) => true,
        }
    }

    /// True when the filter needs a rebuild.
    pub(super) fn run_if_due(
        &mut self,
        resolver: &HostResolver,
        cache_dir: Option<&Path>,
        stop: &Arc<Signal>,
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
            Err(_) if stop.is_raised() => false,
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

pub(crate) fn load_cache(cache_dir: Option<&Path>) {
    let Some(path) = cache_dir.map(|dir| dir.join(CACHE_FILE)) else {
        return;
    };
    let text = match std::fs::read_to_string(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        text => text,
    };
    if let Err(error) = text
        .map_err(|error| error.to_string())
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

fn fetch(
    resolver: &HostResolver,
    cache_dir: Option<&Path>,
    stop: &Arc<Signal>,
) -> Result<bool, String> {
    let failed = |error: HttpError| format!("Could not download the service catalog: {error}");
    let response = onetdns_http::get(CATALOG_URL, Some(CHECK_INTERVAL))
        .resolver(resolver.clone())
        .deny_private_targets()
        .stop_on(stop.clone())
        .call()
        .map_err(failed)?;
    if response.status != 200 {
        return Err(format!(
            "The service catalog download answered with HTTP status {}",
            response.status
        ));
    }
    take(&response.into_bytes().map_err(failed)?, cache_dir)
}

/// True when a newer catalog replaced the current one.
fn take(received: &Buffer, cache_dir: Option<&Path>) -> Result<bool, String> {
    let json = onetdns_http::json_of(received)
        .map_err(|error| format!("Could not read the service catalog: {error}"))?;
    let catalog = Catalog::from_json(&json)?;
    let revision = catalog.revision;
    if !services::adopt(catalog)? {
        return Ok(false);
    }
    if let Some(dir) = cache_dir {
        if let Err(error) = std::fs::create_dir_all(dir)
            .and_then(|()| crate::atomic_file::atomic_write(&dir.join(CACHE_FILE), received))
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
#[path = "../../tests/unit/filters/service_catalog.rs"]
mod tests;
