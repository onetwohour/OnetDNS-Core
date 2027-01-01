use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::error::BoxResult;
use onetdns_core::jobs::JobGroup;
use onetdns_core::signal::Signal;
use onetdns_core::{anyhow, MutexExt};
use onetdns_edge::{dhcp, mac};
use onetdns_resolver::layers;
use onetdns_server::config::{
    build_native_features, build_views, evaluate_lane_gates, NativeHotState,
};
use onetdns_zones::ZoneState;

pub(super) struct NativeDeps<'a> {
    pub(super) cfg: &'a Config,
    pub(super) chain_restart: &'a Mutex<Option<Arc<onetdns_resolver::ChainBuilder>>>,
    pub(super) forward_slot: onetdns_resolver::backend::ForwardSlot,
    pub(super) filters: &'a onetdns_lists::runtime::FilterState,
    pub(super) zones: &'a ZoneState,
    pub(super) dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    pub(super) cache_slot: Arc<onetdns_resolver::cache::CacheSlot>,
    pub(super) recursor_jobs: Arc<JobGroup>,
    pub(super) recorder: Option<onetdns_control::Recorder>,
    pub(super) admission: onetdns_server::Admission,
    pub(super) mac_cache: Arc<mac::MacCache>,
    pub(super) policy_engine: Arc<onetdns_server::GatedSwap<onetdns_policy::PolicyEngine>>,
    pub(super) shutdown: Arc<Signal>,
    pub(super) threads: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
}

pub(super) fn build_native_server(
    deps: NativeDeps<'_>,
) -> BoxResult<(Arc<onetdns_server::NativeServer>, NativeHotState)> {
    let NativeDeps {
        cfg,
        chain_restart,
        forward_slot,
        filters,
        zones,
        dhcp_slot,
        cache_slot,
        recursor_jobs,
        recorder,
        admission,
        mac_cache,
        policy_engine,
        shutdown,
        threads,
    } = deps;
    let local_only_names = Arc::new(layers::LocalOnlyNames::new(
        cfg.domain_needed,
        cfg.bogus_priv,
        cfg.empty_zones,
    ));
    let block_ttl = Arc::new(std::sync::atomic::AtomicU32::new(cfg.blocked_response_ttl));
    let local_ttl = Arc::new(std::sync::atomic::AtomicU32::new(cfg.local_ttl));

    let builder = Arc::new(onetdns_resolver::ChainBuilder {
        base: onetdns_resolver::ResolverBase {
            forward_slot: forward_slot.clone(),
            recurse: onetdns_resolver::RecursiveBase {
                block_ttl: block_ttl.clone(),
                filter: filters.filter.clone(),
                local_ttl: local_ttl.clone(),
                thread_tracker: threads,
                shutdown,
            },
        },
        layers: onetdns_resolver::ChainLayers {
            block_ttl: block_ttl.clone(),
            dhcp_slot: dhcp_slot.clone(),
            health_checks: Arc::default(),
            local_ttl: local_ttl.clone(),
            local_only_names: local_only_names.clone(),
            zone_store: zones.store.clone(),
        },
        cache_slot,
        recursor_jobs,
    });
    let chains = builder.prepare(&onetdns_resolver::ChainPlan::new(cfg));
    let chains = builder.install(chains.map_err(|error| anyhow!(error))?);

    let views = build_views(cfg).map_err(|error| anyhow!(error))?;

    let lane_gates = evaluate_lane_gates(cfg);
    onetdns_core::debug!(
        event = "do53.lane_switch",
        wire = lane_gates.wire,
        cache = lane_gates.cache,
        authority = lane_gates.authority,
        "Decided fast-path eligibility"
    );
    let mut features = build_native_features(cfg, None)?;
    features.wire.lanes = lane_gates;
    features.admission = admission;
    features.chains = Arc::new(chains);
    *chain_restart.lock_recover() = Some(builder);

    let native_server = onetdns_server::NativeServer::new(
        filters.filter.clone(),
        features,
        cfg.blocked_response_ttl,
    )
    .with_ttl_sources(block_ttl, local_ttl)
    .with_recorder(recorder)
    .with_mac_cache(mac_cache)
    .with_safe_search(filters.safe_search.clone())
    .with_policy(policy_engine)
    .with_zones(zones.clone())
    .with_views(views);
    let native_server = Arc::new(native_server);
    let hot_state = NativeHotState {
        features: native_server.features.clone(),
        policy: native_server.policy.clone(),
        views: native_server.views.clone(),
        block_ttl: native_server.block_ttl.clone(),
        local_ttl: native_server.local_ttl.clone(),
        local_only_names,
    };
    Ok((native_server, hot_state))
}
