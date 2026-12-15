//! Builds the filter engine from every rule source, and checks a config for what a build would
//! reject.

use std::path::PathBuf;

use onetdns_config::Config;
use onetdns_filter::services::{Catalog, Service};
use onetdns_filter::{BlockEngine, EngineParts};

use super::compiled_cache::{
    compiled_filter_fingerprint, load_compiled_filter_cache, save_compiled_filter_cache,
    CompiledFilterInputs, ParsedListDir,
};
use super::config_rules::merge_config_filters;
use super::download::blocklist_cache_key;
use super::SubMeta;
use crate::native;
use crate::native::config::{days_mask, map_block, parse_hhmm};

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

pub(crate) struct FilterBuildInputs<'a> {
    pub(crate) blocked_services: &'a [String],
    pub(crate) subscriptions: &'a [SubMeta],
    /// Block rules from the config.
    pub(crate) overlay_block: &'a [String],
    /// Allow rules from the config.
    pub(crate) overlay_allow: &'a [String],
    /// Suffixes answered with REFUSED.
    pub(crate) refused_domains: &'a [String],
    /// Downloaded RPZ texts.
    pub(crate) rpz_texts: &'a [String],
    pub(crate) compiled_filter_cache: Option<&'a std::path::Path>,
    pub(crate) subscription_cache_dir: Option<&'a std::path::Path>,
    /// Asked between lists and sets; true abandons the build.
    pub(crate) stop: &'a dyn Fn() -> bool,
}

/// Inside a `service_schedule` window only the service rules are lifted; blocklists and user
/// rules still apply.
pub(crate) fn service_blocking_paused(cfg: &Config, now: std::time::SystemTime) -> bool {
    let windows = cfg
        .service_schedule
        .iter()
        .filter_map(|window| {
            let days = days_mask(&window.days);
            let start_min = parse_hhmm(&window.start)?;
            let end_min = parse_hhmm(&window.end)?;
            (days != 0).then_some(native::SchedWindow {
                days,
                start_min,
                end_min,
            })
        })
        .collect();
    native::Schedule { windows }.is_active(now)
}

/// Compiles every rule source into one engine, so the query path takes no lock and does not
/// allocate.
#[expect(clippy::too_many_lines)]
pub(crate) fn build_filter_engine_for_config(
    config: &Config,
    input: &FilterBuildInputs<'_>,
) -> Result<BlockEngine, String> {
    let blocked_services = input.blocked_services;
    let subscriptions = input.subscriptions;
    let overlay_block = input.overlay_block;
    let overlay_allow = input.overlay_allow;
    let refused_domains = input.refused_domains;
    let rpz_texts = input.rpz_texts;
    let compiled_filter_cache = input.compiled_filter_cache;
    let subscription_cache_dir = input.subscription_cache_dir;
    let services_paused = service_blocking_paused(config, std::time::SystemTime::now());
    let catalog = onetdns_filter::services::current();
    let service_rules = if services_paused {
        Vec::new()
    } else {
        named_services(&catalog, blocked_services)?
            .into_iter()
            .flat_map(Service::rules)
            .collect()
    };
    let fingerprint = compiled_filter_fingerprint(&CompiledFilterInputs {
        blocklists: &config.blocklists,
        allowlists: &config.allowlists,
        service_rules: &service_rules,
        subscriptions,
        subscription_cache_dir,
        overlay_block,
        overlay_allow,
        rewrites: &config.rewrites,
        local_zones: &config.local_zones,
        refused_domains,
        rpz_files: &config.rpz_files,
        rpz_texts,
    });
    let cached =
        compiled_filter_cache.and_then(|path| load_compiled_filter_cache(path, fingerprint));
    let parts = if let Some(parts) = cached {
        onetdns_core::debug!(event = "filter.cache_loaded", "Loaded prebuilt blocklist");
        parts
    } else {
        let disk_subscription_files: Vec<Option<PathBuf>> = subscriptions
            .iter()
            .map(|meta| {
                subscription_cache_dir
                    .map(|dir| dir.join(blocklist_cache_key(&meta.url)))
                    .filter(|path| path.is_file())
            })
            .collect();
        let subscription_sources: Vec<onetdns_filter::SubscriptionSource<'_>> = subscriptions
            .iter()
            .zip(&disk_subscription_files)
            .map(|(meta, file)| onetdns_filter::SubscriptionSource {
                name: &meta.url,
                rules: match file {
                    Some(path) => onetdns_filter::SubscriptionRules::File(path),
                    None => onetdns_filter::SubscriptionRules::Lines(&meta.lines),
                },
            })
            .collect();

        for meta in subscriptions {
            let cached = subscription_cache_dir
                .is_some_and(|dir| dir.join(blocklist_cache_key(&meta.url)).is_file());
            if !cached && meta.lines.is_empty() {
                onetdns_core::warn!(
                    event = "filter.subscription_unavailable",
                    url = %meta.url,
                    "Subscription cache file is missing; this blocklist's rules are not applied"
                );
            }
        }
        let mut extra_block: Vec<&str> = service_rules.iter().map(String::as_str).collect();
        extra_block.extend(overlay_block.iter().map(String::as_str));
        let overlay_allow_refs: Vec<&str> = overlay_allow.iter().map(String::as_str).collect();
        let mut parsed_lists = compiled_filter_cache
            .and_then(|path| path.parent())
            .map(|dir| ParsedListDir::new(dir.join("parsed-lists")));
        let mut parts = onetdns_filter::load_parts_with_store(
            &config.blocklists,
            &config.allowlists,
            &subscription_sources,
            &extra_block,
            &overlay_allow_refs,
            parsed_lists
                .as_mut()
                .map(|store| store as &mut dyn onetdns_filter::ParsedListStore),
            input.stop,
            |parts| {
                merge_config_filters(
                    parts,
                    &config.rewrites,
                    &config.local_zones,
                    refused_domains,
                    &config.rpz_files,
                )
                .map_err(std::io::Error::other)?;
                for text in rpz_texts {
                    onetdns_filter::parse_rpz_text(text, parts);
                }
                Ok(())
            },
        )
        .map_err(|error| error.to_string())?;
        if let Some(parsed_lists) = &parsed_lists {
            parsed_lists.remove_unused();
        }
        if let Some(path) = compiled_filter_cache {
            save_compiled_filter_cache(path, &mut parts, fingerprint);
        }
        parts
    };

    let policies = config
        .clients
        .iter()
        .map(|client| -> Result<_, String> {
            let ids = client.matched_ids().map(String::from).collect();
            let mut block: Vec<String> = client.blocked_domains().map(String::from).collect();
            if !services_paused {
                let services = named_services(&catalog, &client.blocked_services)?;
                block.extend(
                    services
                        .iter()
                        .flat_map(|service| service.domains.iter().cloned()),
                );
            }
            let allow: Vec<String> = client.allowed_domains().map(String::from).collect();
            Ok(onetdns_filter::ClientPolicy::with_options(
                client.ids.clone(),
                ids,
                client.tags.clone(),
                &block,
                &allow,
                client.disable_filtering,
                client.safe_search,
            )
            .with_log_flags(client.ignore_querylog, client.ignore_stats))
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(BlockEngine::new(parts, map_block(config))
        .with_clients(policies)
        .with_hit_tracking(config.track_rule_hits))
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
    use onetdns_core::{ClientId, ClientInfo, FilterEngine, FilterVerdict, Transport};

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
        assert!(named_services(
            &onetdns_filter::services::current(),
            &["unknown-service".to_string()]
        )
        .is_err());

        let mut config = Config::default();
        config.blocklists.push(std::env::temp_dir().join(format!(
            "onetdns-missing-filter-{}-{}.list",
            std::process::id(),
            line!()
        )));
        let input = FilterBuildInputs {
            blocked_services: &[],
            subscriptions: &[],
            overlay_block: &[],
            overlay_allow: &[],
            refused_domains: &[],
            rpz_texts: &[],
            compiled_filter_cache: None,
            subscription_cache_dir: None,
            stop: &|| false,
        };
        assert!(build_filter_engine_for_config(&config, &input).is_err());

        config.blocklists.clear();
        config.clients.push(onetdns_config::ClientConfig {
            name: "restricted".to_string(),
            blocked_services: vec!["unknown-service".to_string()],
            ..Default::default()
        });
        assert!(build_filter_engine_for_config(&config, &input).is_err());
    }

    #[test]
    fn service_schedule_pauses_only_service_rules() {
        let services = vec!["youtube".to_string()];
        let kept = vec!["||kept.example^".to_string()];
        let input = FilterBuildInputs {
            blocked_services: &services,
            subscriptions: &[],
            overlay_block: &kept,
            overlay_allow: &[],
            refused_domains: &[],
            rpz_texts: &[],
            compiled_filter_cache: None,
            subscription_cache_dir: None,
            stop: &|| false,
        };
        let mut config = Config::default();
        let blocking = build_filter_engine_for_config(&config, &input)
            .unwrap()
            .block_count();

        config.service_schedule = paused_all_day();
        assert!(service_blocking_paused(
            &config,
            std::time::SystemTime::now()
        ));
        let paused = build_filter_engine_for_config(&config, &input)
            .unwrap()
            .block_count();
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

    /// The engine `config` builds with no list files or user rules.
    fn engine_for(config: &Config) -> BlockEngine {
        let input = FilterBuildInputs {
            blocked_services: &[],
            subscriptions: &[],
            overlay_block: &[],
            overlay_allow: &[],
            refused_domains: &[],
            rpz_texts: &[],
            compiled_filter_cache: None,
            subscription_cache_dir: None,
            stop: &|| false,
        };
        build_filter_engine_for_config(config, &input).unwrap()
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
        let engine = engine_for(&config);
        let device = |mac: [u8; 6]| ClientInfo {
            client_id: Some(ClientId::Mac(MacText::new(mac))),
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
        let engine = engine_for(&config);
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
        assert!(
            matches!(
                verdict_for(&engine_for(&config), &name, &kid),
                FilterVerdict::Allow
            ),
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
        let engine = engine_for(&config);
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
        let file = std::env::temp_dir().join(format!(
            "onetdns-rpz-order-{}-{}.rpz",
            std::process::id(),
            line!()
        ));
        std::fs::write(&file, "kept.test CNAME rpz-passthru.\n").unwrap();
        let mut config = Config::default();
        config.rpz_files.push(file.clone());
        let downloaded = ["kept.test CNAME .\nfetched.test CNAME .\n".to_string()];
        let input = FilterBuildInputs {
            blocked_services: &[],
            subscriptions: &[],
            overlay_block: &[],
            overlay_allow: &[],
            refused_domains: &[],
            rpz_texts: &downloaded,
            compiled_filter_cache: None,
            subscription_cache_dir: None,
            stop: &|| false,
        };
        let engine = build_filter_engine_for_config(&config, &input);
        std::fs::remove_file(&file).unwrap();
        let engine = engine.unwrap();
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
