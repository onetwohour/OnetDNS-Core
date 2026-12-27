//! Management API: blocklist subscriptions.

use std::collections::HashSet;

use super::*;
use crate::filters::sources::{self, Claim, Kind, Source, Status, LIST_REFRESH_BUSY};
use onetdns_control::{ApiResponse, FilterApply};
use onetdns_core::json::escape;

const SUBSCRIPTIONS_PATH: &str = "/v1/filter/subscriptions";

struct NewSubscription {
    url: String,
    title: String,
    background: bool,
}

impl NewSubscription {
    fn parse(body: &str) -> Result<Self, String> {
        let request = onetdns_core::json::parse(body)
            .map_err(|_| "Could not parse the JSON request body".to_string())?;
        let text = |key: &str| {
            request
                .get(key)
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let url = text("url");
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err("List URL must start with http:// or https://".to_string());
        }
        let background = match request.get("background") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| "`background` must be true or false".to_string())?,
        };
        Ok(Self {
            url,
            title: text("title"),
            background,
        })
    }
}

fn is_subscribed(cfg: &Config, url: &str) -> bool {
    cfg.blocklist_urls.iter().any(|listed| listed == url)
}

fn ensure_not_subscribed(cfg: &Config, url: &str) -> Result<(), String> {
    if is_subscribed(cfg, url) {
        return Err("This filter list is already registered".to_string());
    }
    Ok(())
}

fn ensure_subscribed(cfg: &Config, url: &str) -> Result<(), String> {
    if !is_subscribed(cfg, url) {
        return Err(format!("Subscription not found: {url}"));
    }
    Ok(())
}

fn subscribe(cfg: &mut Config, url: &str, title: &str) -> Result<(), String> {
    ensure_not_subscribed(cfg, url)?;
    cfg.disabled_blocklist_urls
        .retain(|disabled| disabled != url);
    edit_titled(cfg, |lists| {
        lists.push((url.to_string(), title.to_string()))
    });
    Ok(())
}

/// A URL the config file lists twice is one list, so every entry of it goes.
fn unsubscribe(cfg: &mut Config, url: &str) -> Result<(), String> {
    ensure_subscribed(cfg, url)?;
    cfg.disabled_blocklist_urls
        .retain(|disabled| disabled != url);
    edit_titled(cfg, |lists| lists.retain(|(listed, _)| listed != url));
    Ok(())
}

fn set_enabled(cfg: &mut Config, url: &str, enabled: bool) -> Result<(), String> {
    ensure_subscribed(cfg, url)?;
    let disabled = &mut cfg.disabled_blocklist_urls;
    if enabled {
        disabled.retain(|listed| listed != url);
    } else if !disabled.iter().any(|listed| listed == url) {
        disabled.push(url.to_string());
    }
    Ok(())
}

/// The config pairs titles with the URLs by position, and the titles may end early.
fn edit_titled(cfg: &mut Config, edit: impl FnOnce(&mut Vec<(String, String)>)) {
    let titles = std::mem::take(&mut cfg.blocklist_titles)
        .into_iter()
        .chain(std::iter::repeat(String::new()));
    let mut lists: Vec<(String, String)> = std::mem::take(&mut cfg.blocklist_urls)
        .into_iter()
        .zip(titles)
        .collect();
    edit(&mut lists);
    (cfg.blocklist_urls, cfg.blocklist_titles) = lists.into_iter().unzip();
    while cfg.blocklist_titles.last().is_some_and(String::is_empty) {
        cfg.blocklist_titles.pop();
    }
}

fn json_response(body: &str) -> ApiResponse {
    ("200 OK", "application/json", body.to_string())
}

pub(super) fn error_response(status: &'static str, message: &str) -> ApiResponse {
    (
        status,
        "application/json",
        format!("{{\"error\":{}}}", escape(message)),
    )
}

/// The `error` field of a failed response, or the whole body when it has none.
fn response_error(response: &ApiResponse) -> String {
    onetdns_core::json::parse(&response.2)
        .ok()
        .and_then(|body| {
            body.get("error")
                .and_then(|error| error.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| response.2.clone())
}

fn list_json(
    url: &str,
    title: &str,
    enabled: bool,
    preset: Option<&str>,
    status: &Status,
) -> String {
    let (own_title, rules, updated_unix) = status.saved.as_ref().map_or(("", 0, 0), |saved| {
        (saved.title.as_str(), saved.rules, saved.updated_unix)
    });
    let title = if title.is_empty() { own_title } else { title };
    let mut json = format!(
        "{{\"url\":{},\"title\":{},\"enabled\":{enabled},\"rules\":{rules},\"updated_unix\":{updated_unix}",
        escape(url),
        escape(title)
    );
    if let Some(preset) = preset {
        json.push_str(&format!(",\"preset\":{}", escape(preset)));
    }
    if let Some(error) = &status.error {
        json.push_str(&format!(",\"error\":{}", escape(error)));
    }
    json.push('}');
    json
}

impl ControlDeps {
    /// Subscribed and preset lists with the rule count of each.
    pub(super) fn subscriptions_list(&self) -> String {
        let cfg = self.runtime_cfg.load();
        let mut rules = 0;
        let mut row = |url: &str, title: &str, enabled: bool, preset: Option<&str>| {
            let source = Source::blocklist(url);
            self.filters.sources.adopt(std::slice::from_ref(&source));
            let status = self.filters.sources.status(&source);
            if enabled {
                rules += status.saved.as_ref().map_or(0, |saved| saved.rules);
            }
            list_json(url, title, enabled, preset, &status)
        };
        let mut lists = Vec::new();
        let mut seen = HashSet::new();
        let mut enabled_urls = HashSet::new();
        let titles = cfg.blocklist_titles.iter().map(String::as_str);
        for (url, title) in cfg
            .blocklist_urls
            .iter()
            .zip(titles.chain(std::iter::repeat("")))
        {
            if !seen.insert(url.as_str()) {
                continue;
            }
            let enabled = !cfg.disabled_blocklist_urls.contains(url);
            if enabled {
                enabled_urls.insert(url.as_str());
            }
            lists.push(row(url, title, enabled, None));
        }
        for (url, preset) in sources::presets(&cfg) {
            // A subscription that is turned off does not turn the preset off.
            if enabled_urls.insert(url) {
                lists.push(row(url, "", true, Some(preset)));
            }
        }
        format!(
            "{{\"count\":{},\"block_domains\":{rules},\"lists\":[{}]}}",
            lists.len(),
            lists.join(",")
        )
    }

    /// Downloads the list before subscribing to it, so a list that cannot be downloaded is not
    /// saved. With `background`, the download and save run as a job and the response carries
    /// its id.
    pub(super) fn subscription_add(self: &Arc<Self>, body: &str) -> ApiResponse {
        let request = match NewSubscription::parse(body) {
            Ok(request) => request,
            Err(error) => return error_response("400 Bad Request", &error),
        };
        // Lets a cluster follower refuse before the download instead of after it.
        let check = {
            let _mutation = onetdns_control::api::control_mutation_lock().lock_recover();
            config_write(
                "POST",
                SUBSCRIPTIONS_PATH,
                body,
                &mut || match ensure_not_subscribed(&self.runtime_cfg.load(), &request.url) {
                    Ok(()) => json_response("{}"),
                    Err(error) => error_response("400 Bad Request", &error),
                },
            )
        };
        if !check.0.starts_with('2') {
            return check;
        }
        let Some(claim) = self.filters.sources.claim(&Source::blocklist(&request.url)) else {
            return error_response("409 Conflict", LIST_REFRESH_BUSY);
        };
        if !request.background {
            return self.add_list(&request, claim, body);
        }
        let body = body.to_string();
        self.start_job("add-list", move |deps| {
            let response = deps.add_list(&request, claim, &body);
            if !response.0.starts_with('2') {
                return Err(response_error(&response));
            }
            deps.filters.rebuild_for_job()
        })
    }

    fn add_list(&self, request: &NewSubscription, claim: Claim, body: &str) -> ApiResponse {
        if let Err(error) = claim.refresh(&self.filters.builds, &self.filters.refresh_stop()) {
            return error_response("400 Bad Request", &error);
        }
        // A job builds the filter after the locks are released, so other changes can go on.
        let apply = if request.background {
            FilterApply::Background
        } else {
            FilterApply::Wait
        };
        let response = {
            let _mutation = onetdns_control::api::control_mutation_lock().lock_recover();
            config_write("POST", SUBSCRIPTIONS_PATH, body, &mut || match self
                .edit_filter(apply, |cfg| subscribe(cfg, &request.url, &request.title))
            {
                Ok(result) => {
                    json_response(&format!("{{\"added\":true,{}}}", result.json_fields()))
                }
                Err(error) => error_response("400 Bad Request", &error),
            })
        };
        if response.0.starts_with('2') {
            onetdns_core::info!(
                event = "filter.subscription_added",
                url = %request.url,
                "Added a blocklist"
            );
        } else {
            onetdns_core::warn!(
                event = "filter.subscription_add_failed",
                url = %request.url,
                error = %response_error(&response),
                "Could not add a blocklist"
            );
        }
        response
    }

    pub(super) fn subscription_remove(
        &self,
        url: &str,
        apply: FilterApply,
    ) -> Result<String, String> {
        let result = self.edit_filter(apply, |cfg| unsubscribe(cfg, url.trim()))?;
        Ok(format!("{{\"removed\":true,{}}}", result.json_fields()))
    }

    /// Enables or disables a subscription. A list without a saved copy is downloaded first, or by a
    /// job under `Background`, and is enabled also when that fails: the refresh job tries again.
    pub(super) fn subscription_update(
        self: &Arc<Self>,
        body: &str,
        apply: FilterApply,
    ) -> Result<String, String> {
        let request = onetdns_core::json::parse(body)
            .map_err(|_| "Could not parse the JSON request body".to_string())?;
        let url = request
            .get("url")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .trim();
        let enabled = request
            .get("enabled")
            .and_then(|value| value.as_bool())
            .ok_or_else(|| "`enabled` is required".to_string())?;

        let mut download = enabled.then(|| self.claim_missing(url)).flatten();
        if apply == FilterApply::Wait {
            if let Some(claim) = download.take() {
                let _ = claim.refresh(&self.filters.builds, &self.filters.refresh_stop());
            }
        }
        let result = self.edit_filter(apply, |cfg| set_enabled(cfg, url, enabled))?;
        // Without a free job the refresh job fetches the list at its next look.
        let job = download
            .and_then(|claim| {
                self.run_job("refresh-list", move |deps| {
                    deps.filters.refresh(vec![claim])
                })
                .ok()
            })
            .map_or(String::new(), |id| format!(",\"job\":{id}"));
        Ok(format!(
            "{{\"updated\":true,\"enabled\":{enabled},{}{job}}}",
            result.json_fields()
        ))
    }

    /// The right to download `url` when it is a subscription without a saved copy.
    fn claim_missing(&self, url: &str) -> Option<Claim> {
        if !is_subscribed(&self.runtime_cfg.load(), url) {
            return None;
        }
        let source = Source::blocklist(url);
        let lists = &self.filters.sources;
        lists.adopt(std::slice::from_ref(&source));
        if lists.status(&source).saved.is_some() {
            return None;
        }
        lists.claim(&source)
    }

    /// Downloads one list now, or as a job under `Background`.
    pub(super) fn subscription_refresh(
        self: &Arc<Self>,
        body: &str,
        apply: FilterApply,
    ) -> ApiResponse {
        let url = match refresh_target(body) {
            Ok(url) => url,
            Err(error) => return error_response("400 Bad Request", &error),
        };
        let source = Source::blocklist(&url);
        let cfg = self.runtime_cfg.load();
        if !sources::active(&cfg).contains(&source) {
            let error = ensure_subscribed(&cfg, &url)
                .err()
                .unwrap_or_else(|| "A disabled subscription cannot be refreshed".to_string());
            return error_response("400 Bad Request", &error);
        }
        let Some(claim) = self.filters.sources.claim(&source) else {
            return error_response("409 Conflict", LIST_REFRESH_BUSY);
        };
        match apply {
            FilterApply::Wait => match self.filters.refresh(vec![claim]) {
                Ok(()) => json_response("{\"refreshed\":true}"),
                Err(error) => error_response("400 Bad Request", &error),
            },
            FilterApply::Background => self.start_job("refresh-list", move |deps| {
                deps.filters.refresh(vec![claim])
            }),
        }
    }

    /// Starts a job that refreshes every blocklist in use that no other job is fetching.
    pub(super) fn job_refresh(self: &Arc<Self>) -> ApiResponse {
        let mut lists = sources::active(&self.runtime_cfg.load());
        lists.retain(|source| source.kind == Kind::Blocklist);
        let claims: Vec<Claim> = lists
            .iter()
            .filter_map(|source| self.filters.sources.claim(source))
            .collect();
        if claims.is_empty() && !lists.is_empty() {
            return error_response("409 Conflict", LIST_REFRESH_BUSY);
        }
        self.start_job("refresh-lists", move |deps| deps.filters.refresh(claims))
    }
}

fn refresh_target(body: &str) -> Result<String, String> {
    let request = onetdns_core::json::parse(body)
        .map_err(|_| "Could not parse the JSON request body".to_string())?;
    Ok(request
        .get("url")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .trim()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Config {
        Config::from_toml_str(text).unwrap()
    }

    #[test]
    fn a_subscription_edit_keeps_every_title_with_its_list() {
        let mut cfg = config(
            "blocklist_urls = [\"https://a.example\", \"https://b.example\", \"https://a.example\", \"https://c.example\"]\nblocklist_titles = [\"첫째\", \"둘째\", \"다시 첫째\"]\ndisabled_blocklist_urls = [\"https://a.example\"]\n",
        );
        assert!(subscribe(&mut cfg, "https://b.example", "둘").is_err());
        subscribe(&mut cfg, "https://d.example", "넷째").unwrap();
        unsubscribe(&mut cfg, "https://a.example").unwrap();
        assert_eq!(
            cfg.blocklist_urls,
            [
                "https://b.example",
                "https://c.example",
                "https://d.example"
            ]
        );
        assert_eq!(cfg.blocklist_titles, ["둘째", "", "넷째"]);
        assert!(cfg.disabled_blocklist_urls.is_empty());
        assert!(unsubscribe(&mut cfg, "https://a.example").is_err());

        unsubscribe(&mut cfg, "https://d.example").unwrap();
        assert_eq!(cfg.blocklist_titles, ["둘째"], "빈 제목이 남았습니다");
    }

    #[test]
    fn a_subscription_is_disabled_once() {
        let mut cfg = config("blocklist_urls = [\"https://a.example\"]\n");
        for _ in 0..2 {
            set_enabled(&mut cfg, "https://a.example", false).unwrap();
        }
        assert_eq!(cfg.disabled_blocklist_urls, ["https://a.example"]);
        set_enabled(&mut cfg, "https://a.example", true).unwrap();
        assert!(cfg.disabled_blocklist_urls.is_empty());
        assert!(set_enabled(&mut cfg, "https://b.example", true).is_err());
    }
}
