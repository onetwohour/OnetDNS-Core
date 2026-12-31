use std::time::SystemTime;

use onetdns_config::{parse_hhmm, Config};
use onetdns_core::memory::Share;
use onetdns_filter::services::{self, Catalog, Service};
use onetdns_filter::{
    BlockEngine, ClientPolicy, EngineParts, FilterSources, LoadError, ParsedListStore, Subscription,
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

/// Lifts only the service rules.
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

pub(crate) struct BuiltFilter {
    pub(super) engine: BlockEngine,
    pub(super) services_paused: bool,
    pub(super) left_out: Vec<(Source, String)>,
}

/// Leaves out lists that cannot be used: no list server may stop DNS.
pub(crate) fn build_filter(
    config: &Config,
    store: &SourceStore,
    room: Share,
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
    let held: usize = policies.iter().map(ClientPolicy::held).sum();
    let rules_room = room.held().checked_sub(held);
    let rules_room = rules_room.ok_or("Not enough memory is left for the rules of clients")?;
    let mut lists = store.copies(sources::active(config));
    let mut left_out = Vec::new();
    let parts = loop {
        match compiled_parts(config, &service_rules, &lists, store, rules_room, stop) {
            Ok(parts) => break parts,
            Err(LoadError {
                error,
                subscription: Some(at),
            }) => left_out.push((lists.remove(at).source, error.to_string())),
            Err(failed) => return Err(failed.error.to_string()),
        }
    };
    let track_hits = config.track_rule_hits;
    let engine = BlockEngine::within(room, parts, policies, track_hits, map_block(config));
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
    room: usize,
    stop: &dyn Fn() -> bool,
) -> Result<EngineParts, LoadError> {
    let compile = |parsed: Option<&mut dyn ParsedListStore>| {
        compile(config, service_rules, lists, room, parsed, stop)
    };
    let Some(dir) = store.dir() else {
        return compile(None);
    };
    let cache = dir.join("compiled-filter.bin");
    let fingerprint = compiled_filter_fingerprint(config, service_rules, lists);
    if let Some(parts) = load_compiled_filter_cache(&cache, fingerprint, room) {
        onetdns_core::debug!(event = "filter.cache_loaded", "Loaded prebuilt blocklist");
        return Ok(parts);
    }
    let mut parsed_lists = ParsedListDir::new(dir.join("parsed-lists"));
    let parts = compile(Some(&mut parsed_lists))?;
    parsed_lists.remove_unused();
    save_compiled_filter_cache(&cache, &parts, fingerprint);
    Ok(parts)
}

fn compile(
    config: &Config,
    service_rules: &[String],
    lists: &[ListCopy],
    room: usize,
    parsed_lists: Option<&mut dyn ParsedListStore>,
    stop: &dyn Fn() -> bool,
) -> Result<EngineParts, LoadError> {
    let subscriptions = lists.iter().map(|list| Subscription {
        name: &list.source.url,
        path: &list.path,
        is_rpz: list.source.kind == Kind::Rpz,
    });
    let subscriptions: Vec<Subscription<'_>> = subscriptions.collect();
    let block_rules = service_rules.iter().chain(&config.block_rules);
    let block_rules: Vec<&str> = block_rules.map(String::as_str).collect();
    let allow_rules: Vec<&str> = config.allow_rules.iter().map(String::as_str).collect();
    let sources = FilterSources {
        blocklists: &config.blocklists,
        allowlists: &config.allowlists,
        rpz_files: &config.rpz_files,
        subscriptions: &subscriptions,
        block_rules: &block_rules,
        allow_rules: &allow_rules,
    };
    let mut parts = onetdns_filter::load_parts(&sources, room, parsed_lists, stop)?;
    merge_config_filters(config, &mut parts).map_err(std::io::Error::other)?;
    if parts.held() > room {
        return Err(sources.too_large(room));
    }
    Ok(parts)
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

/// Does not read the list files.
pub(crate) fn validate_filter_config(config: &Config) -> Result<(), String> {
    let catalog = onetdns_filter::services::current();
    named_services(&catalog, &config.blocked_services)?;
    for client in &config.clients {
        named_services(&catalog, &client.blocked_services)?;
    }
    for file in &config.rpz_files {
        onetdns_filter::check_rpz_file(file).map_err(|error| error.to_string())?;
    }
    merge_config_filters(config, &mut EngineParts::default())
}

#[cfg(test)]
#[path = "../../tests/unit/filters/build.rs"]
mod tests;
