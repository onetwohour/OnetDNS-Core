//! The query handler a generation serves with, built from the config and the parts the
//! generation already opened.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::{AccessControl, MutexExt, RateLimiter};

use crate::config::ChainRebuild;
use crate::error::BoxResult;
use crate::native::config::{
    build_authority_settings, build_native_features, build_views, evaluate_lane_gates, LaneFacts,
    NativeHotState,
};
use crate::native::GatePresence;
use crate::resolver::upstream::build_client_upstream_routes;
use crate::threads::JobGroup;
use crate::zones::ZoneState;
use crate::{cache, filters, native, os::mac, resolver, resolver::layers};
use onetdns_edge::dhcp;

/// This generation's handles for building the query handler.
pub(super) struct NativeDeps<'a> {
    pub(super) cfg: &'a Config,
    /// Receives the handle that rebuilds the default chain.
    pub(super) chain_restart: &'a Mutex<Option<ChainRebuild>>,
    pub(super) forward_slot: native::ForwardSlot,
    pub(super) filters: &'a filters::runtime::FilterState,
    pub(super) zones: &'a ZoneState,
    /// `None` while the service is off.
    pub(super) dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    /// Filled when the default chain is installed.
    pub(super) cache_slot: Arc<Mutex<Option<cache::CacheHandle>>>,
    pub(super) recursor_jobs: Arc<JobGroup>,
    pub(super) recorder: Option<onetdns_control::Recorder>,
    pub(super) acl: Arc<dyn AccessControl>,
    pub(super) rate_limiters: Vec<Arc<dyn RateLimiter>>,
    pub(super) mac_cache: Arc<mac::MacCache>,
    pub(super) policy_engine: Arc<native::GatedSwap<onetdns_policy::PolicyEngine>>,
    /// Incoming NOTIFY wakes secondary refresh.
    pub(super) notify_kick: Arc<native::NotifyKick>,
    pub(super) shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// Threads to wait for when the generation ends.
    pub(super) threads: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
}

/// Installs the default chain, wraps per-client upstream routes in the same common layers, and
/// adds the fast paths and feature set. Returns the handler and the state hot apply swaps with
/// it.
#[expect(clippy::too_many_lines)]
pub(super) fn build_native_server(
    deps: NativeDeps<'_>,
) -> BoxResult<(Arc<native::NativeServer>, NativeHotState)> {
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
        acl,
        rate_limiters,
        mac_cache,
        policy_engine,
        notify_kick,
        shutdown,
        threads,
    } = deps;
    let local_only_names = Arc::new(layers::LocalOnlyNames::new(
        cfg.domain_needed,
        cfg.bogus_priv,
        cfg.empty_zones,
    ));
    let timeout = Duration::from_secs(cfg.query_timeout_secs);
    let block_ttl = Arc::new(std::sync::atomic::AtomicU32::new(cfg.blocked_response_ttl));
    let local_ttl = Arc::new(std::sync::atomic::AtomicU32::new(cfg.local_ttl));
    let split_local_wire_cache = Arc::new(std::sync::OnceLock::new());

    let plan = resolver::ChainPlan::new(cfg);

    let default_chain = Arc::new(resolver::DefaultChain {
        base: resolver::ResolverBase {
            forward_slot: forward_slot.clone(),
            recurse: resolver::RecursiveBase {
                block_ttl: block_ttl.clone(),
                filter: filters.filter.clone(),
                local_ttl: local_ttl.clone(),
                thread_tracker: threads,
                shutdown: shutdown.clone(),
            },
        },
        layers: resolver::ChainLayers {
            block_ttl: block_ttl.clone(),
            dhcp_slot: dhcp_slot.clone(),
            local_ttl: local_ttl.clone(),
            local_only_names: local_only_names.clone(),
            recorder: recorder.clone(),
            shutdown,
            split_local_wire_cache: split_local_wire_cache.clone(),
            zone_store: zones.store.clone(),
        },
        cache_slot: cache_slot.clone(),
        recursor_jobs,
    });
    let resolver::InstalledChain {
        resolver: chain,
        recursor: lane_recursor,
        anchors: recursor_anchors,
        shared_cache,
        ..
    } = default_chain.install(
        default_chain
            .prepare(&plan)
            .map_err(|error| crate::anyhow!(error))?,
    );

    let client_upstreams: Vec<native::ClientUpstream> = build_client_upstream_routes(cfg, timeout)
        .map_err(|e| crate::anyhow!(e))?
        .into_iter()
        .map(|mut route| {
            let Some(own) = route.resolver.take() else {
                return Ok(route);
            };
            let kind = resolver::ChainBase::Route {
                upstreams: route.namespace_key(),
                anchors: recursor_anchors.clone(),
            };
            let (wrapped, _) = default_chain.layers.wrap_common_layers(
                &plan,
                own,
                false,
                false,
                kind,
                shared_cache.as_ref(),
            )?;
            route.resolver = Some(wrapped);
            Ok(route)
        })
        .collect::<Result<_, String>>()
        .map_err(|e| crate::anyhow!(e))?;

    let views = build_views(cfg).map_err(|error| crate::anyhow!(error))?;

    // The fast path structure is built regardless of conditions, which live in the feature set;
    // a config change swaps only that set, keeping sockets and threads.
    let authority_wire_path = Some(zones.store.clone());

    let wire_fast_path = cache_slot.lock_recover().clone().map(|response_cache| {
        let _ = split_local_wire_cache.set(response_cache.clone());
        (
            cache::wire::WireEntryFactory::new(cfg.min_ttl, cfg.max_ttl),
            response_cache,
        )
    });

    let lane_facts = LaneFacts {
        views_present: views.gate_present(),
        policy_present: policy_engine.present(),
    };
    let lane_gates = evaluate_lane_gates(cfg, &lane_facts);
    onetdns_core::debug!(
        event = "do53.lane_switch",
        wire = lane_gates.wire,
        authority = lane_gates.authority,
        reactor = lane_gates.reactor,
        "Decided fast-path eligibility"
    );
    let mut features = build_native_features(cfg, None)?;
    features.lanes = lane_gates;

    // The chain goes in a swappable slot, so a config change rebuilds only the chain, not threads
    // and sockets.
    let chain_slot = Arc::new(native::ResolverSlot::new(chain));
    *chain_restart.lock_recover() = Some(ChainRebuild {
        chain: default_chain,
        slot: (*chain_slot).clone(),
    });

    let mut native_server = native::NativeServer::new(
        filters.filter.clone(),
        acl,
        rate_limiters,
        chain_slot.clone(),
        cfg.blocked_response_ttl,
    )
    .with_ttl_sources(block_ttl, local_ttl)
    .with_client_upstreams(client_upstreams)
    .with_features(features)
    .with_recorder(recorder)
    .with_mac_cache(mac_cache)
    .with_safe_search(filters.safe_search.clone())
    .with_policy(policy_engine)
    .with_xfr(zones.store.clone(), Vec::new())
    .with_notify_kick(notify_kick)
    .with_journal(zones.journal.clone())
    .with_views(views)
    .with_authority_wire_path(authority_wire_path)
    .with_wire_fast_path(wire_fast_path);
    native_server
        .replace_authority(build_authority_settings(cfg).map_err(|error| crate::anyhow!(error))?);
    {
        let notify = zones.notify.clone();
        native_server = native_server.with_update_notify(Arc::new(move |origin, serial| {
            notify.enqueue(origin, serial)
        }));
    }
    if let Some(ch) = cache_slot.lock_recover().clone() {
        let resolver =
            native::LaneResolver::of(cfg.backend, lane_recursor, forward_slot.forwarder());
        native_server = native_server.with_reactor_lane_runtime(resolver, ch, 32);
    }
    let native_server = Arc::new(native_server);
    let hot_state = NativeHotState {
        features: native_server.features.clone(),
        policy: native_server.policy.clone(),
        views: native_server.views.clone(),
        block_ttl: native_server.block_ttl.clone(),
        local_ttl: native_server.local_ttl.clone(),
        local_only_names,
        authority: native_server.authority.clone(),
    };
    Ok((native_server, hot_state))
}
