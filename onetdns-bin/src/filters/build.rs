//! Builds the filter engine from every rule source, and checks a config for what a build would
//! reject.

use std::io::Read;
use std::path::Path;
use std::time::SystemTime;

use onetdns_config::{parse_hhmm, Config};
use onetdns_filter::services::{self, Catalog, Service};
use onetdns_filter::{
    BlockEngine, ClientPolicy, EngineParts, ParsedListStore, SubscriptionSource, MAX_LIST_BYTES,
};

use super::compiled_cache::{
    compiled_filter_fingerprint, load_compiled_filter_cache, save_compiled_filter_cache,
    ParsedListDir,
};
use super::config_rules::merge_config_filters;
use super::sources::{self, Kind, ListCopy, SourceStore};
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
}

/// Compiles every rule source into one engine, so the query path takes no lock and does not
/// allocate. `stop` is asked between lists and sets; true abandons the build.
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
    let lists = store.copies(sources::active(config));
    let parts = compiled_parts(config, &service_rules, &lists, store.dir(), stop)?;
    let engine = BlockEngine::new(parts, map_block(config))
        .with_clients(policies)
        .with_hit_tracking(config.track_rule_hits);
    Ok(BuiltFilter {
        engine,
        services_paused,
    })
}

/// The rules of the lists and of the config, read from the cache in `dir` while that still matches.
fn compiled_parts(
    config: &Config,
    service_rules: &[String],
    lists: &[ListCopy],
    dir: Option<&Path>,
    stop: &dyn Fn() -> bool,
) -> Result<EngineParts, String> {
    let Some(dir) = dir else {
        return compile(config, service_rules, lists, None, stop);
    };
    let cache = dir.join("compiled-filter.bin");
    let fingerprint = compiled_filter_fingerprint(config, service_rules, lists);
    if let Some(parts) = load_compiled_filter_cache(&cache, fingerprint) {
        onetdns_core::debug!(event = "filter.cache_loaded", "Loaded prebuilt blocklist");
        return Ok(parts);
    }
    let mut parsed_lists = ParsedListDir::new(dir.join("parsed-lists"));
    let mut parts = compile(config, service_rules, lists, Some(&mut parsed_lists), stop)?;
    parsed_lists.remove_unused();
    save_compiled_filter_cache(&cache, &mut parts, fingerprint);
    Ok(parts)
}

fn compile(
    config: &Config,
    service_rules: &[String],
    lists: &[ListCopy],
    parsed_lists: Option<&mut dyn ParsedListStore>,
    stop: &dyn Fn() -> bool,
) -> Result<EngineParts, String> {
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
                let mut text = String::new();
                feed.open()?
                    .take(MAX_LIST_BYTES)
                    .read_to_string(&mut text)?;
                onetdns_filter::parse_rpz_text(&text, parts);
            }
            Ok(())
        },
    )
    .map_err(|error| error.to_string())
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
mod tests {
    use super::*;
    use onetdns_config::Rewrite;
    use onetdns_core::mac::MacText;
    use onetdns_core::test_scratch::ScratchDir;
    use onetdns_core::{ClientId, ClientInfo, FilterEngine, FilterVerdict, Transport};

    /// The engine that `config` builds in a directory of its own.
    fn engine_for(config: &Config) -> Result<BlockEngine, String> {
        let dir = ScratchDir::new();
        let store = SourceStore::offline(&dir.join("lists"));
        build_filter(config, &store, &|| false).map(|built| built.engine)
    }

    #[test]
    fn a_deferred_change_is_rejected_for_what_a_build_would_reject() {
        assert!(validate_filter_config(&Config::default()).is_ok());

        let unknown_service = Config {
            blocked_services: vec!["no-such-service".to_string()],
            ..Config::default()
        };
        let error = validate_filter_config(&unknown_service).unwrap_err();
        assert!(error.contains("no-such-service"), "{error}");

        let unknown_client_service = Config {
            clients: vec![onetdns_config::ClientConfig {
                name: "kids".to_string(),
                blocked_services: vec!["no-such-client-service".to_string()],
                ..Default::default()
            }],
            ..Config::default()
        };
        let error = validate_filter_config(&unknown_client_service).unwrap_err();
        assert!(error.contains("no-such-client-service"), "{error}");

        let bad_rewrite = Config {
            rewrites: vec![Rewrite {
                domain: "a*b.example".to_string(),
                answer: "192.0.2.1".to_string(),
            }],
            ..Config::default()
        };
        let error = validate_filter_config(&bad_rewrite).unwrap_err();
        assert!(error.contains("rewrites[0].domain"), "{error}");
    }

    #[test]
    fn invalid_filter_sources_and_services_cannot_fail_open() {
        let dir = ScratchDir::new();
        let missing_list = Config {
            blocklists: vec![dir.join("missing-filter.list")],
            ..Config::default()
        };
        assert!(engine_for(&missing_list).is_err());

        let unknown_service = Config {
            blocked_services: vec!["unknown-service".to_string()],
            ..Config::default()
        };
        assert!(engine_for(&unknown_service).is_err());

        let unknown_client_service = Config {
            clients: vec![onetdns_config::ClientConfig {
                name: "restricted".to_string(),
                blocked_services: vec!["unknown-service".to_string()],
                ..Default::default()
            }],
            ..Config::default()
        };
        assert!(engine_for(&unknown_client_service).is_err());
    }

    #[test]
    fn service_schedule_pauses_only_service_rules() {
        let mut config = Config {
            blocked_services: vec!["youtube".to_string()],
            block_rules: vec!["||kept.example^".to_string()],
            ..Config::default()
        };
        let blocking = engine_for(&config).unwrap().block_count();

        config.service_schedule = paused_all_day();
        assert!(service_blocking_paused(&config, SystemTime::now()));
        let paused = engine_for(&config).unwrap().block_count();
        assert!(paused < blocking, "{paused} < {blocking}");
        assert!(paused >= 1, "사용자 규칙은 남아야 한다");
    }

    fn paused_all_day() -> Vec<onetdns_config::ScheduleWindow> {
        ["00:00", "12:00"]
            .iter()
            .zip(["12:00", "00:00"])
            .map(|(start, end)| onetdns_config::ScheduleWindow {
                days: vec!["all".to_string()],
                start: start.to_string(),
                end: end.to_string(),
            })
            .collect()
    }

    fn from_address(source: &str) -> ClientInfo<'static> {
        ClientInfo {
            source_ip: source.parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        }
    }

    fn verdict_for(engine: &BlockEngine, name: &str, client: &ClientInfo) -> FilterVerdict {
        let name = onetdns_proto::Name::from_str(name).unwrap();
        engine.verdict(&name, onetdns_proto::RecordType::A, client)
    }

    #[test]
    fn a_client_profile_finds_its_device_by_the_mac_it_names() {
        let mut config = Config::default();
        config.clients.push(onetdns_config::ClientConfig {
            name: "tv".to_string(),
            mac: vec!["AA-BB-CC-DD-EE-0F".to_string()],
            block: vec!["tracker.example".to_string()],
            ..Default::default()
        });
        let engine = engine_for(&config).unwrap();
        let device = |mac: [u8; 6]| ClientInfo {
            client_id: Some(ClientId::Neighbor(MacText::new(mac))),
            ..from_address("192.0.2.1")
        };
        assert!(
            matches!(
                verdict_for(
                    &engine,
                    "tracker.example",
                    &device([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])
                ),
                FilterVerdict::Block(_)
            ),
            "프로필에 적은 MAC 의 장치에는 그 프로필의 규칙이 적용돼야 합니다"
        );
        assert!(
            matches!(
                verdict_for(
                    &engine,
                    "tracker.example",
                    &device([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10])
                ),
                FilterVerdict::Allow
            ),
            "대조군이 무효입니다: 다른 장치에는 프로필의 규칙이 적용되지 않아야 합니다"
        );
    }

    #[test]
    fn a_client_profile_blocks_its_services_unless_service_blocking_is_paused() {
        let mut config = Config::default();
        config.clients.push(onetdns_config::ClientConfig {
            name: "kids".to_string(),
            ids: vec!["192.0.2.1/32".parse().unwrap()],
            blocked_services: vec!["youtube".to_string()],
            ..Default::default()
        });
        let engine = engine_for(&config).unwrap();
        let catalog = onetdns_filter::services::current();
        let name = format!("www.{}", catalog.get("youtube").unwrap().domains[0]);
        let kid = from_address("192.0.2.1");
        assert!(
            matches!(verdict_for(&engine, &name, &kid), FilterVerdict::Block(_)),
            "프로필에 적은 서비스는 그 클라이언트에게 막혀야 합니다: {name}"
        );
        assert!(
            matches!(
                verdict_for(&engine, &name, &from_address("192.0.2.2")),
                FilterVerdict::Allow
            ),
            "대조군이 무효입니다: 다른 클라이언트에게는 막지 않아야 합니다"
        );

        config.service_schedule = paused_all_day();
        let paused = engine_for(&config).unwrap();
        assert!(
            matches!(verdict_for(&paused, &name, &kid), FilterVerdict::Allow),
            "서비스 차단을 멈춘 시간에는 프로필에 적은 서비스도 막지 않아야 합니다"
        );
    }

    #[test]
    fn a_client_profile_reads_its_lists_in_the_rule_spelling() {
        let mut config = Config::default();
        config.clients.push(onetdns_config::ClientConfig {
            name: "kids".to_string(),
            ids: vec!["192.0.2.1/32".parse().unwrap()],
            block: vec!["||tracker.example^".to_string()],
            allow: vec!["@@||ok.tracker.example^".to_string()],
            ..Default::default()
        });
        let engine = engine_for(&config).unwrap();
        let kid = from_address("192.0.2.1");
        assert!(
            matches!(
                verdict_for(&engine, "www.tracker.example", &kid),
                FilterVerdict::Block(_)
            ),
            "||이름^ 으로 적은 차단 항목은 그 이름과 하위 도메인을 막아야 합니다"
        );
        assert!(
            matches!(
                verdict_for(&engine, "ok.tracker.example", &kid),
                FilterVerdict::Allow
            ),
            "@@||이름^ 으로 적은 허용 항목은 차단 항목보다 우선해야 합니다"
        );
        assert!(
            matches!(
                verdict_for(&engine, "www.tracker.example", &from_address("192.0.2.2")),
                FilterVerdict::Allow
            ),
            "대조군이 무효입니다: 다른 클라이언트에게는 막지 않아야 합니다"
        );
    }

    #[test]
    /// The operator's zone files rank before the zones downloaded from `rpz_urls`.
    fn an_rpz_file_ranks_before_a_downloaded_zone() {
        let dir = ScratchDir::new();
        let file = dir.join("rpz-order.rpz");
        std::fs::write(&file, "kept.test CNAME rpz-passthru.\n").unwrap();
        let feed = sources::Source {
            kind: Kind::Rpz,
            url: "https://zones.example/policy.rpz".to_string(),
        };
        let config = Config {
            rpz_files: vec![file],
            rpz_urls: vec![feed.url.clone()],
            ..Config::default()
        };
        let store = SourceStore::offline(&dir.join("lists"));
        store.save(&feed, "kept.test CNAME .\nfetched.test CNAME .\n");
        let engine = build_filter(&config, &store, &|| false).unwrap().engine;
        let client = from_address("192.0.2.1");
        assert!(
            matches!(
                verdict_for(&engine, "kept.test", &client),
                FilterVerdict::Allow
            ),
            "설정 파일의 RPZ 영역이 받아 온 영역보다 앞서야 합니다"
        );
        assert!(
            matches!(
                verdict_for(&engine, "fetched.test", &client),
                FilterVerdict::Block(_)
            ),
            "대조군이 무효입니다: 받아 온 영역을 읽지 않았습니다"
        );
    }
}
