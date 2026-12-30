//! Builds the filter engine from every rule source, and checks a config for what a build would
//! reject.

use std::time::SystemTime;

use onetdns_config::{parse_hhmm, Config};
use onetdns_filter::services::{self, Catalog, Service};
use onetdns_filter::{
    BlockEngine, ClientPolicy, EngineParts, NoRoom, ParsedListStore, SubscriptionSource,
};

use super::compiled_cache::{
    compiled_filter_fingerprint, load_compiled_filter_cache, save_compiled_filter_cache,
    ParsedListDir,
};
use super::config_rules::merge_config_filters;
use super::sources::{self, Kind, ListCopy, Source, SourceStore};
use crate::native;
use crate::native::config::{days_mask, map_block};

fn named_services<'c>(catalog: &'c Catalog, names: &[String]) -> Result<Vec<&'c Service>, String> {
    names
        .iter()
        .map(|name| {
            catalog
                .get(name)
                .ok_or_else(|| format!("Unsupported blocked service: {name}"))
        })
        .collect()
}

/// Inside a `service_schedule` window only the service rules are lifted; blocklists and user
/// rules still apply.
pub(super) fn service_blocking_paused(cfg: &Config, now: SystemTime) -> bool {
    let windows = cfg
        .service_schedule
        .iter()
        .filter_map(|window| {
            let days = days_mask(&window.days);
            let start_min = parse_hhmm(&window.start)?.into();
            let end_min = parse_hhmm(&window.end)?.into();
            (days != 0).then_some(native::SchedWindow {
                days,
                start_min,
                end_min,
            })
        })
        .collect();
    native::Schedule { windows }.is_active(now)
}

/// An engine that is not running yet.
pub(crate) struct BuiltFilter {
    pub(super) engine: BlockEngine,
    /// Whether it was built inside a `service_schedule` window.
    pub(super) services_paused: bool,
    pub(super) left_out: Vec<(Source, String)>,
}

/// Leaves out the largest downloads that do not fit: no list server may stop DNS.
pub(crate) fn build_filter(
    config: &Config,
    store: &SourceStore,
    stop: &dyn Fn() -> bool,
) -> Result<BuiltFilter, String> {
    let services_paused = service_blocking_paused(config, SystemTime::now());
    let catalog = services::current();
    let service_rules: Vec<String> = if services_paused {
        Vec::new()
    } else {
        named_services(&catalog, &config.blocked_services)?
            .into_iter()
            .flat_map(Service::rules)
            .collect()
    };
    let policies = client_policies(config, &catalog, services_paused)?;
    let mut lists = store.copies(sources::active(config));
    let mut left_out = Vec::new();
    let parts = loop {
        let error = match compiled_parts(config, &service_rules, &lists, store, stop) {
            Ok(parts) => break parts,
            Err(error) => error,
        };
        let largest = NoRoom::of(&error)
            .and_then(|no_room| no_room.subscription)
            .and_then(|at| {
                let is_blocklist = |list: &ListCopy| list.source.kind == Kind::Blocklist;
                let mut blocklists = (0..lists.len()).filter(|&at| is_blocklist(&lists[at]));
                blocklists.nth(at)
            })
            .ok_or_else(|| error.to_string())?;
        left_out.push((lists.remove(largest).source, error.to_string()));
    };
    let engine = BlockEngine::new(parts, map_block(config))
        .with_clients(policies)
        .with_hit_tracking(config.track_rule_hits);
    Ok(BuiltFilter {
        engine,
        services_paused,
        left_out,
    })
}

fn compiled_parts(
    config: &Config,
    service_rules: &[String],
    lists: &[ListCopy],
    store: &SourceStore,
    stop: &dyn Fn() -> bool,
) -> std::io::Result<EngineParts> {
    let compile = |parsed: Option<&mut dyn ParsedListStore>| {
        compile(config, service_rules, lists, store.room(), parsed, stop)
    };
    let Some(dir) = store.dir() else {
        return compile(None);
    };
    let cache = dir.join("compiled-filter.bin");
    let fingerprint = compiled_filter_fingerprint(config, service_rules, lists);
    if let Some(parts) = load_compiled_filter_cache(&cache, fingerprint) {
        onetdns_core::debug!(event = "filter.cache_loaded", "Loaded prebuilt blocklist");
        return Ok(parts);
    }
    let mut parsed_lists = ParsedListDir::new(dir.join("parsed-lists"));
    let mut parts = compile(Some(&mut parsed_lists))?;
    parsed_lists.remove_unused();
    save_compiled_filter_cache(&cache, &mut parts, fingerprint);
    Ok(parts)
}

fn compile(
    config: &Config,
    service_rules: &[String],
    lists: &[ListCopy],
    room: usize,
    parsed_lists: Option<&mut dyn ParsedListStore>,
    stop: &dyn Fn() -> bool,
) -> std::io::Result<EngineParts> {
    let of_kind = |kind| lists.iter().filter(move |list| list.source.kind == kind);
    let subscriptions: Vec<SubscriptionSource<'_>> = of_kind(Kind::Blocklist)
        .map(|list| SubscriptionSource {
            name: &list.source.url,
            path: &list.path,
        })
        .collect();
    let block_rules = service_rules.iter().chain(&config.block_rules);
    let block_rules: Vec<&str> = block_rules.map(String::as_str).collect();
    let allow_rules: Vec<&str> = config.allow_rules.iter().map(String::as_str).collect();
    onetdns_filter::load_parts_with_store(
        &config.blocklists,
        &config.allowlists,
        &subscriptions,
        room,
        &block_rules,
        &allow_rules,
        parsed_lists,
        stop,
        |parts| {
            merge_config_filters(
                parts,
                &config.rewrites,
                &config.local_zones,
                &config.refused_domains,
                &config.rpz_files,
            )
            .map_err(std::io::Error::other)?;
            for feed in of_kind(Kind::Rpz) {
                onetdns_filter::read_rpz_list(feed.open()?, parts)?;
            }
            Ok(())
        },
    )
}

fn client_policies(
    config: &Config,
    catalog: &Catalog,
    services_paused: bool,
) -> Result<Vec<ClientPolicy>, String> {
    config
        .clients
        .iter()
        .map(|client| {
            let ids = client.matched_ids().map(String::from).collect();
            let mut block: Vec<String> = client.blocked_domains().map(String::from).collect();
            if !services_paused {
                let services = named_services(catalog, &client.blocked_services)?;
                block.extend(
                    services
                        .iter()
                        .flat_map(|service| service.domains.iter().cloned()),
                );
            }
            let allow: Vec<String> = client.allowed_domains().map(String::from).collect();
            Ok(ClientPolicy::with_options(
                client.ids.clone(),
                ids,
                client.tags.clone(),
                &block,
                &allow,
                client.disable_filtering,
                client.safe_search,
            )
            .named(&client.name)
            .with_log_flags(client.ignore_querylog, client.ignore_stats))
        })
        .collect()
}

/// Checks what a filter build can reject, except list files, without paying for the lists.
pub(crate) fn validate_filter_config(config: &Config) -> Result<(), String> {
    let catalog = onetdns_filter::services::current();
    named_services(&catalog, &config.blocked_services)?;
    for client in &config.clients {
        named_services(&catalog, &client.blocked_services)?;
    }
    merge_config_filters(
        &mut EngineParts::default(),
        &config.rewrites,
        &config.local_zones,
        &config.refused_domains,
        &config.rpz_files,
    )
}

#[cfg(test)]
#[path = "../../tests/unit/filters/build.rs"]
mod tests;
