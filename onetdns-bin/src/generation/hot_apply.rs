//! Applies a config change to the running generation without building a new one.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_control::FilterApply;
use onetdns_core::{MutexExt, SnapshotCell};

use super::build_user_creds;
use crate::config::keys::ApplyGroup;
use crate::config::{
    backend_uses_forward, config_changed_keys, hot_reload_groups, normalize_config_for_comparison,
    runtime_config_update_lock, service_restart_keys, HotConfigApply, LOCAL_ONLY_CONFIG_KEYS,
};
use crate::config::{ChainRebuild, RestartHook, RestartHooks, Start};
use crate::edge::{reconcile_edge_services, EdgeRollback};
use crate::filters::runtime::FilterState;
use crate::filters::{build_filter, validate_filter_config, BuiltFilter};
use crate::native::config::{
    build_authority_settings, build_native_features, build_policy_engine, build_views,
    evaluate_lane_gates, runtime_access_control, runtime_rate_limiters, telemetry_consumed,
    DynamicAccessControl, DynamicRateLimiter, LaneFacts, NativeHotState,
};
use crate::resolver::host::{blocklist_host_resolver, revocation_host_resolver};
use crate::resolver::upstream::build_forward_backend;
use crate::resolver::PreparedChain;
use crate::threads::JobGroup;
use crate::tls_material::install_upstream_tls_policy;
use crate::transport::{PreparedTls, TlsSlots};
use crate::zones::notify::NotifyTargets;
use crate::zones::{check_zone_files, read_sources, Basis, SourceRead, ZoneBuild, ZoneState};
use crate::{cache, native, os::mac, resolver};
use onetdns_edge::{dhcp, dhcp6};

/// Steps that undo effects already applied. Register a step before causing its effect: one
/// that fails midway may have half-applied it.
#[derive(Default)]
struct Undo<'a>(Vec<Box<dyn FnOnce() -> Result<(), String> + 'a>>);

impl<'a> Undo<'a> {
    fn push(&mut self, step: impl FnOnce() -> Result<(), String> + 'a) {
        self.0.push(Box::new(step));
    }

    /// On failure runs every step in reverse and adds the steps that failed to the error.
    fn check<T>(&mut self, result: Result<T, String>) -> Result<T, String> {
        result.map_err(|error| {
            let failed: Vec<String> = std::mem::take(&mut self.0)
                .into_iter()
                .rev()
                .filter_map(|step| step().err())
                .collect();
            if failed.is_empty() {
                error
            } else {
                format!(
                    "{error}; restoring the previous configuration also failed: {}",
                    failed.join("; ")
                )
            }
        })
    }
}

pub(crate) fn anonymize_prefixes(cfg: &Config) -> Option<onetdns_control::AnonymizePrefixes> {
    cfg.anonymize_client_ip
        .then_some(onetdns_control::AnonymizePrefixes {
            v4: cfg.anonymize_client_ip_v4_prefix,
            v6: cfg.anonymize_client_ip_v6_prefix,
        })
}

/// An empty path turns that storage off.
pub(crate) fn persist_opts(
    cfg: &Config,
    config_path: Option<&std::path::Path>,
) -> onetdns_control::PersistOpts {
    onetdns_control::PersistOpts {
        stats_file: cfg
            .stats_file
            .clone()
            .filter(|path| !path.as_os_str().is_empty()),
        flush_secs: cfg.persist_flush_secs,
        querylog_store: querylog_store(cfg, config_path),
    }
}

/// Unset: `querylog` beside the config file, skipped with a warning if it cannot be opened.
/// Open with the query log off too: the writer still deletes what passes the retention period.
fn querylog_store(
    cfg: &Config,
    config_path: Option<&std::path::Path>,
) -> Option<onetdns_control::StoreOpts> {
    let (dir, optional) = match &cfg.querylog_dir {
        Some(dir) if dir.as_os_str().is_empty() => return None,
        Some(dir) => (dir.clone(), false),
        None => (config_path?.parent()?.join("querylog"), true),
    };
    Some(onetdns_control::StoreOpts {
        dir,
        max_bytes: cfg.querylog_store_bytes(),
        retention_secs: cfg.querylog_retention_secs,
        optional,
    })
}

/// The handles of this generation that a hot apply swaps.
pub(crate) struct HotApplyDeps {
    pub(crate) restarts: RestartHooks,
    pub(crate) zones: ZoneState,
    pub(crate) filters: FilterState,
    /// `None` without a dashboard listener.
    pub(crate) console_auth: Arc<Mutex<Option<Arc<onetdns_control::Auth>>>>,
    pub(crate) control_proxy: Arc<SnapshotCell<onetdns_control::ProxyPolicy>>,
    pub(crate) runtime_cfg: Arc<SnapshotCell<Config>>,
    pub(crate) acl_state: Arc<DynamicAccessControl>,
    pub(crate) rate_state: Arc<DynamicRateLimiter>,
    pub(crate) recorder: onetdns_control::Recorder,
    pub(crate) forward_slot: native::ForwardSlot,
    /// `None` while not forwarding.
    pub(crate) forward_stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
    /// `None` until the query handler is built.
    pub(crate) native_hot_state: Arc<Mutex<Option<NativeHotState>>>,
    pub(crate) stats: onetdns_control::Stats,
    pub(crate) edge_services: Arc<JobGroup>,
    /// `None` while DHCPv4 is off.
    pub(crate) dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    /// `None` while DHCPv6 is off.
    pub(crate) dhcp6_slot: Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>>,
    /// `None` without an encrypted listener.
    pub(crate) tls_slots: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    /// Where the `tls_self_signed_host` certificate is kept; `None` without a config file.
    pub(crate) self_signed_tls: Option<std::path::PathBuf>,
    pub(crate) vendor_db: Arc<SnapshotCell<mac::VendorDb>>,
    pub(crate) mac_cache: Arc<mac::MacCache>,
    /// Resolves the host names in the server's own HTTP requests.
    pub(crate) blocklist_resolver_slot: Arc<Mutex<onetdns_http::HostResolver>>,
    /// Resolves the OCSP and CRL hosts of upstream certificates.
    pub(crate) revocation_resolver_slot: Arc<Mutex<onetdns_http::HostResolver>>,
    pub(crate) cache_slot: Arc<cache::CacheSlot>,
    pub(crate) config_path: Option<std::path::PathBuf>,
}

/// What `prepare` built, not yet in the running state. The steps are separate functions so
/// their locals do not pile up in one frame; dashboard connection threads have small stacks.
struct Prepared {
    /// `None` when no group changes it.
    native_state: Option<NativeHotState>,
    reopen: Reopen,
    chain: Option<ChainRebuild>,
    tls: Option<(PreparedTls, Arc<TlsSlots>)>,
    filter: Option<BuiltFilter>,
    forward: Option<(
        Arc<onetdns_forward::Forwarder>,
        onetdns_forward::ForwardStats,
    )>,
    native: PreparedNative,
    users: Option<Vec<onetdns_control::UserCred>>,
    persist: Option<onetdns_control::PersistChange>,
    /// Taken by `run_effects`.
    authority: Option<PreparedAuthority>,
    notify_targets: Option<NotifyTargets>,
    /// Zone transfers and the ZSK rollover under the new config.
    zone_jobs: Vec<Start>,
}

/// The restarts of what listens on ports or talks to peers; `None` where the change leaves it.
struct Reopen {
    listeners: Option<RestartHook>,
    raft: Option<RestartHook>,
    lease_sync: Option<RestartHook>,
    /// Also `None` when neither the dashboard address nor its sharing with DoH changes.
    rebind: Option<RestartHook>,
}

impl Reopen {
    /// Reopens listening addresses, the cluster and lease sync under `next`.
    fn run<'a>(
        &'a self,
        previous: &'a Config,
        next: &Config,
        undo: &mut Undo<'a>,
    ) -> Result<(), String> {
        // Nothing binds a port another still holds, and any two may trade ports: the dashboard
        // and Raft first let go of the ports the others take, and the dashboard opens its new
        // ones last.
        let dashboard = self
            .rebind
            .as_ref()
            .and_then(|_| dashboard_released(previous, next));
        let raft = self
            .raft
            .as_ref()
            .and_then(|_| raft_released(previous, next));
        if let (Some(rebind), Some(released)) = (&self.rebind, &dashboard) {
            undo.push(move || rebind(previous));
            undo.check(rebind(released))?;
        }
        if let (Some(restart), Some(released)) = (&self.raft, &raft) {
            undo.push(move || restart(previous));
            undo.check(restart(released))?;
        }
        if let Some(sync) = &self.listeners {
            undo.push(move || sync(previous));
            undo.check(sync(next))?;
            onetdns_core::info!(
                event = "listener.reloaded",
                plain = next.listen.len(),
                "Matched listening addresses to the configuration; unchanged addresses stayed up"
            );
        }
        if let Some(restart) = &self.raft {
            match raft {
                Some(released) => undo.push(move || restart(&released)),
                None => undo.push(move || restart(previous)),
            }
            undo.check(restart(next))?;
            onetdns_core::info!(
                event = "cluster.reloaded",
                raft = next.cluster_raft,
                peers = next.cluster_raft_peers.len(),
                "Restarted clustering without stopping DNS"
            );
        }
        if let Some(sync) = &self.lease_sync {
            undo.push(move || sync(previous));
            undo.check(sync(next))?;
        }
        if let Some(rebind) = &self.rebind {
            match dashboard {
                Some(released) => undo.push(move || rebind(&released)),
                None => undo.push(move || rebind(previous)),
            }
            undo.check(rebind(next))?;
        }
        Ok(())
    }
}

/// `previous` without the dashboard addresses DNS listeners or Raft take in `next`, or None when
/// they take none.
fn dashboard_released(previous: &Config, next: &Config) -> Option<Config> {
    let (mut claims, _) = next.dns_listen_addrs();
    claims.extend(next.raft_addr().map(|addr| (addr, "cluster_raft_listen")));
    let taken = |held: Option<std::net::SocketAddr>| {
        held.is_some_and(|held| {
            claims
                .iter()
                .any(|(claim, _)| onetdns_config::bind_overlap(*claim, held))
        })
    };
    let http = taken(previous.control_listen);
    let https = previous.shared_dashboard_addr().is_none() && taken(previous.control_listen_https);
    (http || https).then(|| {
        let mut released = previous.clone();
        if http {
            released.control_listen = None;
        }
        if https {
            released.control_listen_https = None;
        }
        released
    })
}

/// `previous` with Raft off when a DNS listener or the dashboard takes its port in `next`, or None
/// when none does.
fn raft_released(previous: &Config, next: &Config) -> Option<Config> {
    let held = previous.raft_addr()?;
    next.takes_tcp_port(held).then(|| Config {
        cluster_raft: false,
        ..previous.clone()
    })
}

/// The query handler state that `publish_native` swaps in.
struct PreparedNative {
    /// `None` until the query handler exists.
    features: Option<native::NativeFeatures>,
    policy: Option<Arc<onetdns_policy::PolicyEngine>>,
    views: Option<native::Views>,
}

struct PreparedAuthority {
    settings: native::AuthoritySettings,
    sources: Vec<SourceRead>,
    basis: Basis,
    build: ZoneBuild,
}

struct Effects {
    chain: Option<PreparedChain>,
    /// Zones the new store added or gave a new serial, notified once the apply stands.
    notices: Vec<(onetdns_proto::Name, u32)>,
    /// Lets the router advertisements of the new edge services go out once the apply stands.
    announce: Arc<AtomicBool>,
}

/// Lookups made while preparing a config leave from its `query_source`, as they do at startup.
/// Only this thread's do: the others keep the running source until the config commits.
struct QuerySourceTrial(Option<onetdns_forward::TrialSource>);

impl QuerySourceTrial {
    fn start(next: &Config, groups: &[ApplyGroup]) -> Self {
        let trial = groups
            .contains(&ApplyGroup::QuerySource)
            .then(|| onetdns_forward::trial_query_source(next.query_source, next.query_source_v6));
        Self(trial)
    }

    fn keep(self, next: &Config) {
        if self.0.is_some() {
            onetdns_forward::set_query_source(next.query_source, next.query_source_v6);
        }
    }
}

/// Groups that need the query handler state. Cluster is one because the DNS Cookie server
/// secret derives from the cluster secret.
fn needs_native_state(groups: &[ApplyGroup]) -> bool {
    groups.iter().any(|group| {
        matches!(
            *group,
            ApplyGroup::Chain
                | ApplyGroup::Cluster
                | ApplyGroup::Forward
                | ApplyGroup::Native
                | ApplyGroup::Policy
                | ApplyGroup::Views
                | ApplyGroup::BlockTtl
                | ApplyGroup::LocalTtl
        )
    })
}

/// The hook in `slot`, `Some(None)` when `group` did not change, and `None` when it changed before
/// the hook was set up.
fn changed_hook<T: Clone>(
    groups: &[ApplyGroup],
    group: ApplyGroup,
    slot: &Mutex<Option<T>>,
) -> Option<Option<T>> {
    if !groups.contains(&group) {
        return Some(None);
    }
    slot.lock_recover().clone().map(Some)
}

/// Features are rebuilt from all of `next` whatever changed, since keys of other groups set them too.
fn prepare_native(
    previous: &Config,
    next: &Config,
    groups: &[ApplyGroup],
    state: Option<&NativeHotState>,
) -> Result<PreparedNative, String> {
    let features = match state {
        Some(state) => Some(build_native_features(
            next,
            Some((previous, &state.features.load())),
        )?),
        None => None,
    };
    let policy = if groups.contains(&ApplyGroup::Policy) {
        Some(Arc::new(build_policy_engine(next)?))
    } else {
        None
    };
    let views = if groups.contains(&ApplyGroup::Views) {
        Some(build_views(next)?)
    } else {
        None
    };
    Ok(PreparedNative {
        features,
        policy,
        views,
    })
}

/// One hot apply for each way a change can reach the filter.
pub(crate) struct HotAppliers {
    pub(crate) wait: HotConfigApply,
    pub(crate) background: HotConfigApply,
    /// The generation holds this for as long as it runs. The appliers reach it only through a weak
    /// reference: the dashboard and Raft keep them past the generation, and the restart hooks in
    /// `restarts` keep the dashboard, so a strong one would keep every generation alive.
    pub(crate) handles: Arc<HotApplyDeps>,
}

pub(crate) fn build(deps: HotApplyDeps) -> HotAppliers {
    let handles = Arc::new(deps);
    let applier = |filter_apply: FilterApply| -> HotConfigApply {
        let deps = Arc::downgrade(&handles);
        Arc::new(move |next: &Config, _requested_changed: &[String]| {
            let deps = deps.upgrade().ok_or(
                "The DNS service is restarting; apply the change again once it is running",
            )?;
            deps.apply(next, filter_apply)
        })
    };
    HotAppliers {
        wait: applier(FilterApply::Wait),
        background: applier(FilterApply::Background),
        handles,
    }
}

impl HotApplyDeps {
    /// Returns false when the change needs a restart.
    fn apply(
        &self,
        next: &Config,
        filter_apply: FilterApply,
    ) -> Result<(bool, Vec<String>), String> {
        let _runtime_update_guard = runtime_config_update_lock().lock_recover();
        let previous_cfg = self.runtime_cfg.load();

        // Defaults filled in at startup are not in the file; comparing with the file alone would
        // read them as removed and close the untouched dashboard listener.
        let next = &normalize_config_for_comparison(&previous_cfg, next);

        let changed = config_changed_keys(&previous_cfg, next);
        if changed.is_empty() {
            return Ok((true, changed));
        }
        if !service_restart_keys(&previous_cfg, next, &changed).is_empty() {
            check_zone_files(next)?;
            return Ok((false, changed));
        }

        let groups = hot_reload_groups(&previous_cfg, next, &changed);

        // Only a build can tell whether a list file is usable, so those changes wait for one.
        let defer_filter = filter_apply == FilterApply::Background
            && groups.contains(&ApplyGroup::Filter)
            && !changed
                .iter()
                .any(|key| matches!(key.as_str(), "blocklists" | "allowlists"));
        let filter_build = (groups.contains(&ApplyGroup::Filter) && !defer_filter)
            .then(|| self.filters.builds.change_turn());
        let source = QuerySourceTrial::start(next, &groups);

        // hot-apply:begin
        let Some(mut prepared) = self.prepare(&previous_cfg, next, &groups, defer_filter)? else {
            check_zone_files(next)?;
            return Ok((false, changed));
        };
        let effects = self.run_effects(&previous_cfg, next, &groups, &mut prepared)?;
        let zone_jobs = std::mem::take(&mut prepared.zone_jobs);
        self.commit(next, &groups, &changed, *prepared, effects);
        // hot-apply:end
        if let Some(turn) = &filter_build {
            turn.installed();
        }
        source.keep(next);
        // Each waits for the job it takes over from, which may be in the middle of a transfer.
        for start in zone_jobs {
            start();
        }

        // A dashboard address or storage file can appear or vanish here, and without a new
        // generation the startup decision would otherwise stay.
        self.recorder
            .set_collecting(telemetry_consumed(next, self.config_path.as_deref()));
        onetdns_core::info!(
            event = "config.runtime_hot_applied",
            changed = changed.len(),
            keys = ?changed,
            "Updated the running configuration"
        );
        // A generation logs every advisory when it starts; a change logs the ones it brought.
        super::warn_advisories(next.advisories_since(&previous_cfg));
        Ok((true, changed))
    }

    /// Builds everything from `next` without touching running state. `None` asks for a restart
    /// because a restart hook is not set up yet.
    fn prepare(
        &self,
        previous: &Config,
        next: &Config,
        groups: &[ApplyGroup],
        defer_filter: bool,
    ) -> Result<Option<Box<Prepared>>, String> {
        let RestartHooks {
            chain: chain_rebuild,
            lease_sync: lease_sync_restart,
            raft: raft_restart,
            listeners: listener_sync,
            control: control_rebind,
            ..
        } = &self.restarts;

        let native_state = self.native_hot_state.lock_recover().clone();
        if native_state.is_none() && needs_native_state(groups) {
            return Ok(None);
        }
        let Some(listeners) = changed_hook(groups, ApplyGroup::Listeners, listener_sync) else {
            return Ok(None);
        };
        let Some(raft) = changed_hook(groups, ApplyGroup::Cluster, raft_restart) else {
            return Ok(None);
        };
        let Some(chain) = changed_hook(groups, ApplyGroup::Chain, chain_rebuild) else {
            return Ok(None);
        };
        // Changing `listen_doh` alone can start or stop sharing.
        let rebind = if next.shared_dashboard_addr() != previous.shared_dashboard_addr()
            || groups.contains(&ApplyGroup::ControlTokens)
                && (next.control_listen != previous.control_listen
                    || next.control_listen_https != previous.control_listen_https)
        {
            Some(
                control_rebind
                    .lock_recover()
                    .clone()
                    .ok_or("The dashboard listener is not ready yet")?,
            )
        } else {
            None
        };
        let lease_sync = if groups
            .iter()
            .any(|group| matches!(*group, ApplyGroup::Cluster | ApplyGroup::ControlTokens))
        {
            lease_sync_restart.lock_recover().clone()
        } else {
            None
        };

        // No slot means no listener uses the certificate yet; opening one later builds it from the
        // config of that time. A config that stops serving TLS may drop the certificate too, and
        // leaves the slots unused.
        let slots = self.tls_slots.lock_recover().clone();
        let serves_tls = next.tls_enabled() || next.control_listen_https.is_some();
        let tls = match slots {
            Some(slots) if groups.contains(&ApplyGroup::Tls) && serves_tls => Some((
                TlsSlots::prepare(next, self.self_signed_tls.as_deref())?,
                slots,
            )),
            _ => None,
        };
        let filter = self.prepare_filter(next, groups, defer_filter)?;
        let forward = self.prepare_forward(previous, next, groups)?;
        let native = prepare_native(previous, next, groups, native_state.as_ref())?;
        let users = if groups.contains(&ApplyGroup::ConsoleAccounts) {
            Some(build_user_creds(next)?)
        } else {
            None
        };
        let (authority, notify_targets) = self.prepare_authority(next, groups)?.unzip();
        let zone_jobs = self.stage_zone_jobs(next, groups)?;
        let persist = if groups.contains(&ApplyGroup::Persistence) {
            let opts = persist_opts(next, self.config_path.as_deref());
            Some(self.stats.prepare_persist(opts).map_err(|error| {
                format!("Could not apply the statistics or query log storage settings: {error}")
            })?)
        } else {
            None
        };
        Ok(Some(Box::new(Prepared {
            native_state,
            reopen: Reopen {
                listeners,
                raft,
                lease_sync,
                rebind,
            },
            chain,
            tls,
            filter,
            forward,
            native,
            users,
            persist,
            authority,
            notify_targets,
            zone_jobs,
        })))
    }

    /// `None` when the rules did not change or wait for the deferred build.
    fn prepare_filter(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
        defer: bool,
    ) -> Result<Option<BuiltFilter>, String> {
        if defer {
            validate_filter_config(next)?;
            return Ok(None);
        }
        if !groups.contains(&ApplyGroup::Filter) {
            return Ok(None);
        }
        build_filter(next, &self.filters.sources, &|| false).map(Some)
    }

    /// A new forward backend when forwarding starts or its settings change; it keeps counting from
    /// the running one.
    fn prepare_forward(
        &self,
        previous: &Config,
        next: &Config,
        groups: &[ApplyGroup],
    ) -> Result<
        Option<(
            Arc<onetdns_forward::Forwarder>,
            onetdns_forward::ForwardStats,
        )>,
        String,
    > {
        let rebuilt = backend_uses_forward(next.backend)
            && (groups.contains(&ApplyGroup::Forward) || !backend_uses_forward(previous.backend));
        if !rebuilt {
            return Ok(None);
        }
        let previous = self.forward_stats.lock_recover().clone();
        build_forward_backend(next, previous.as_ref()).map(Some)
    }

    /// The zone store and NOTIFY targets of a changed authority config.
    fn prepare_authority(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
    ) -> Result<Option<(PreparedAuthority, NotifyTargets)>, String> {
        if !groups.contains(&ApplyGroup::Authority) {
            return Ok(None);
        }
        let zones = &self.zones;
        let settings = build_authority_settings(next)?;
        let notify_targets = NotifyTargets::from_config(&next.notify, &settings.tsig_keys)?;
        // A source may take seconds to answer, which zone changes do not wait for.
        let running = zones.ledger.lock_recover().running();
        let sources = read_sources(next, &running)?;
        let ledger = zones.ledger.lock_recover();
        let build = zones.build(
            &ledger,
            next,
            &settings.tsig_keys,
            &settings.zone_signers,
            &sources,
        )?;
        let basis = ledger.basis(zones.store.load_full());
        Ok(Some((
            PreparedAuthority {
                settings,
                sources,
                basis,
                build,
            },
            notify_targets,
        )))
    }

    /// Makes the jobs that go by the authority config ready to start under `next`.
    fn stage_zone_jobs(&self, next: &Config, groups: &[ApplyGroup]) -> Result<Vec<Start>, String> {
        if !groups.contains(&ApplyGroup::Authority) {
            return Ok(Vec::new());
        }
        [&self.restarts.zone_transfer, &self.restarts.zsk_rollover]
            .into_iter()
            .filter_map(|slot| slot.lock_recover().clone())
            .map(|restart| restart(next))
            .collect()
    }

    /// Restarts work under `next` and undoes what already restarted if any of it fails. The zones
    /// come last: a secondary may take them as soon as they are served, so they are not withdrawn.
    fn run_effects(
        &self,
        previous: &Config,
        next: &Config,
        groups: &[ApplyGroup],
        prepared: &mut Prepared,
    ) -> Result<Effects, String> {
        let HotApplyDeps {
            edge_services,
            dhcp_slot,
            dhcp6_slot,
            mac_cache,
            ..
        } = self;
        let authority = prepared.authority.take();
        let prepared = &*prepared;

        let mut undo = Undo::default();
        let follow_mac = |cfg: &Config| {
            mac_cache
                .follow(cfg)
                .map_err(|error| format!("Could not start reading the neighbor table: {error}"))
        };
        undo.push(move || follow_mac(previous));
        undo.check(follow_mac(next))?;
        let announce = Arc::new(AtomicBool::new(false));
        if groups.contains(&ApplyGroup::EdgeServices) {
            let kept = EdgeRollback::keep(dhcp_slot, dhcp6_slot);
            undo.push(move || kept.undo(previous, edge_services, dhcp_slot, dhcp6_slot, mac_cache));
            undo.check(reconcile_edge_services(
                next,
                edge_services,
                dhcp_slot,
                dhcp6_slot,
                mac_cache,
                &announce,
            ))?;
            onetdns_core::info!(
                event = "edge.reloaded",
                "Restarted DHCP services without stopping DNS"
            );
        }
        // The chain reads the DHCP lease pool, so it is built after DHCP is reconciled.
        let chain = match &prepared.chain {
            Some(chain) => Some(undo.check(chain.chain.prepare(&resolver::ChainPlan::new(next)))?),
            None => None,
        };
        prepared.reopen.run(previous, next, &mut undo)?;
        let notices = match authority {
            Some(authority) => undo.check(self.swap_zones(next, authority))?,
            None => Vec::new(),
        };
        Ok(Effects {
            chain,
            notices,
            announce,
        })
    }

    /// Returns the zones the new store added or gave a new serial. Nothing changes when it fails.
    fn swap_zones(
        &self,
        next: &Config,
        authority: PreparedAuthority,
    ) -> Result<Vec<(onetdns_proto::Name, u32)>, String> {
        let PreparedAuthority {
            settings,
            sources,
            basis,
            build,
        } = authority;
        let zones = &self.zones;
        let native = self.native_hot_state.lock_recover().clone();
        let mut ledger = zones.ledger.lock_recover();
        let build = if ledger.basis(zones.store.load_full()) == basis {
            build
        } else {
            // A dynamic update, a transfer or a source changed a zone since.
            zones.build(
                &ledger,
                next,
                &settings.tsig_keys,
                &settings.zone_signers,
                &sources,
            )?
        };
        let saved = build.save()?;
        // The settings and the zones change under one lock, so a dynamic update never signs a zone
        // with the keys of another config.
        let signers = Arc::new(settings.zone_signers.clone());
        if let Some(native) = native {
            native.authority.store(Arc::new(settings));
        }
        Ok(zones.install(&mut ledger, saved, signers))
    }

    /// Only puts prepared parts into their slots, so it cannot fail.
    fn commit(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
        changed: &[String],
        prepared: Prepared,
        effects: Effects,
    ) {
        let Prepared {
            native_state,
            chain,
            tls,
            filter,
            forward,
            native,
            users,
            persist,
            notify_targets,
            ..
        } = prepared;
        self.swap_control_plane(next, groups, users, persist);
        if let Some((prepared, slots)) = tls {
            slots.install(prepared);
            onetdns_core::info!(
                event = "tls.certificate_reloaded",
                "Replaced the TLS certificate without closing listening addresses"
            );
        }
        self.swap_upstreams(next, groups, forward);
        let filter_deferred = self.swap_filter(next, groups, filter);
        if groups.contains(&ApplyGroup::Acl) {
            self.acl_state.replace(runtime_access_control(next));
        }
        if groups.contains(&ApplyGroup::RateLimit) {
            self.rate_state.replace(runtime_rate_limiters(next));
        }
        if let Some(targets) = notify_targets {
            self.zones.notify.replace_targets(targets);
            onetdns_core::info!(
                event = "authority.reloaded",
                zones = next.zones.len(),
                "Replaced the DNS zone configuration without interrupting DNS"
            );
        }
        for (origin, serial) in effects.notices {
            self.zones.notify.enqueue(&origin, serial);
        }
        effects.announce.store(true, Ordering::Release);

        self.runtime_cfg.store(Arc::new(next.clone()));
        // The deferred build reads the stored config.
        if filter_deferred {
            self.filters.deferred_rebuild.request();
        }
        let chain_generation = match (chain, effects.chain) {
            (Some(chain), Some(prepared)) => {
                let installed = chain.chain.install(prepared);
                chain.slot.replace(installed.resolver);
                onetdns_core::info!(
                    event = "chain.rebuilt",
                    "Rebuilt and swapped the resolver chain; DNS kept answering"
                );
                Some((installed.cache, installed.recursor))
            }
            _ => None,
        };
        self.publish_native(
            next,
            groups,
            changed,
            native_state,
            native,
            chain_generation,
        );
    }

    /// None of this changes an answer, so its order against the publish does not matter.
    fn swap_control_plane(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
        users: Option<Vec<onetdns_control::UserCred>>,
        persist: Option<onetdns_control::PersistChange>,
    ) {
        if groups.contains(&ApplyGroup::Log) {
            onetdns_core::log::set_level_or_default(next.log_level.as_deref());
        }
        if groups.contains(&ApplyGroup::ControlTokens) {
            if let Some(auth) = self.console_auth.lock_recover().as_ref() {
                let mut admin = next.control_admin_tokens.clone();
                if !next.control_token.is_empty() {
                    admin.push(next.control_token.clone());
                }
                auth.replace_tokens(admin, next.control_readonly_tokens.clone());
            }
            self.control_proxy
                .store(Arc::new(super::control_proxy_policy(next)));
            onetdns_core::info!(
                event = "control.tokens_reloaded",
                "Updated the control token without stopping DNS"
            );
        }
        if let Some(users) = users {
            if let Some(auth) = self.console_auth.lock_recover().as_ref() {
                auth.replace_users(users);
            }
            onetdns_core::info!(
                event = "console.accounts_reloaded",
                accounts = next.users.len(),
                "Updated dashboard accounts without interrupting DNS"
            );
        }
        if groups.contains(&ApplyGroup::MacVendor) {
            self.vendor_db
                .store(Arc::new(mac::VendorDb::load(next.mac_vendor_db.as_deref())));
        }
        if groups.contains(&ApplyGroup::QueryLog) {
            self.recorder.reconfigure(
                next.querylog,
                anonymize_prefixes(next),
                next.querylog_ignored.clone(),
                next.querylog_capacity(),
                next.querylog_retention_secs,
                next.stats_retention_secs,
            );
        }
        if let Some(change) = persist {
            self.stats.commit_persist(change);
        }
    }

    /// How the server reaches upstreams and list hosts, and what it trusts from them.
    fn swap_upstreams(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
        forward: Option<(
            Arc<onetdns_forward::Forwarder>,
            onetdns_forward::ForwardStats,
        )>,
    ) {
        if groups
            .iter()
            .any(|group| matches!(*group, ApplyGroup::Chain | ApplyGroup::Forward))
        {
            *self.blocklist_resolver_slot.lock_recover() = blocklist_host_resolver(next);
            *self.revocation_resolver_slot.lock_recover() = revocation_host_resolver(next);
        }
        if let Some((forwarder, stats)) = forward {
            self.forward_slot.replace(forwarder);
            *self.forward_stats.lock_recover() = Some(stats);
        } else if !backend_uses_forward(next.backend) {
            // Counts of a forwarder no query reaches would pass for the listed upstreams'.
            *self.forward_stats.lock_recover() = None;
        }
        if groups.contains(&ApplyGroup::DnssecClock) {
            onetdns_dnssec::set_accept_expired(next.dnssec_accept_expired);
        }
        if groups.contains(&ApplyGroup::UpstreamTls) {
            install_upstream_tls_policy(next, slot_host_resolver(&self.revocation_resolver_slot));
        }
    }

    /// Returns whether the rules wait for the deferred build.
    fn swap_filter(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
        built: Option<BuiltFilter>,
    ) -> bool {
        if groups.contains(&ApplyGroup::SafeSearch) {
            self.filters
                .safe_search
                .store(next.safe_search, Ordering::Release);
        }
        let deferred = groups.contains(&ApplyGroup::Filter) && built.is_none();
        if let Some(built) = built {
            self.filters.install(built);
        }
        deferred
    }

    /// Publishes the feature set once, after every other state that changes answers. Showing the
    /// chain generation first would cache answers made under old conditions; bumping the wire
    /// generation first would tag entries built from old state as new. The gates are rechecked
    /// whatever changed, since the keys that close a path span several groups.
    fn publish_native(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
        changed: &[String],
        state: Option<NativeHotState>,
        native: PreparedNative,
        chain_generation: Option<(cache::CacheHandle, Option<Arc<onetdns_recurse::Recursor>>)>,
    ) {
        let Some(state) = state.or_else(|| self.native_hot_state.lock_recover().clone()) else {
            return;
        };
        let PreparedNative {
            features: rebuilt,
            policy,
            views,
        } = native;
        if groups.contains(&ApplyGroup::BlockTtl) {
            state
                .block_ttl
                .store(next.blocked_response_ttl, Ordering::Release);
        }
        if groups.contains(&ApplyGroup::LocalTtl) {
            state.local_ttl.store(next.local_ttl, Ordering::Release);
        }
        let local_only_changed = rebuilt.is_some()
            && changed
                .iter()
                .any(|key| LOCAL_ONLY_CONFIG_KEYS.contains(&key.as_str()));
        if rebuilt.is_some() {
            state
                .local_only_names
                .set(next.domain_needed, next.bogus_priv, next.empty_zones);
        }
        if let Some(policy) = policy {
            state.policy.store(policy);
        }
        if let Some(views) = views {
            state.views.store(Arc::new(views));
        }
        let current = state.features.load();
        let mut features = rebuilt.unwrap_or_else(|| (*current).clone());
        // The forward slot was swapped above, so the lane takes the forwarder the chain now asks.
        let forwarder = self.forward_slot.forwarder();
        match chain_generation {
            Some((cache, recursor)) => features.adopt_chain(
                cache::wire::WireEntryFactory::new(next.min_ttl, next.max_ttl),
                cache,
                native::LaneResolver::of(next.backend, recursor, forwarder),
            ),
            None => {
                features.lane_runtime = current.lane_runtime.as_ref().map(|runtime| {
                    let recursor = runtime.recursor().cloned();
                    runtime.resolved_by(native::LaneResolver::of(next.backend, recursor, forwarder))
                })
            }
        }
        features.lanes = evaluate_lane_gates(
            next,
            &LaneFacts {
                views_present: state.views.present(),
                policy_present: state.policy.present(),
            },
        );
        let responses_changed = groups.iter().any(|group| {
            matches!(
                *group,
                ApplyGroup::Chain
                    | ApplyGroup::Forward
                    | ApplyGroup::Native
                    | ApplyGroup::Policy
                    | ApplyGroup::Views
                    | ApplyGroup::LocalTtl
            )
        });
        features.wire_epoch = if responses_changed {
            current.wire_epoch.wrapping_add(1)
        } else {
            current.wire_epoch
        };
        let lanes = features.lanes;
        state.features.store(Arc::new(features));
        if lanes != current.lanes {
            onetdns_core::debug!(
                event = "do53.lane_switch",
                wire = lanes.wire,
                authority = lanes.authority,
                reactor = lanes.reactor,
                "Reopened and closed fast paths for the changed configuration"
            );
        }
        // Flush after publishing; flushing first lets a lane still on the old conditions refill
        // the cache.
        if local_only_changed {
            let flushed = self.cache_slot.clear();
            onetdns_core::info!(
                event = "cache.flushed_for_local_only",
                flushed,
                "Cleared the response cache because local-only name handling changed"
            );
        }
    }
}

/// Asks whichever resolver is in `slot` at the time of the lookup.
pub(crate) fn slot_host_resolver(
    slot: &Arc<Mutex<onetdns_http::HostResolver>>,
) -> onetdns_http::HostResolver {
    let slot = slot.clone();
    Arc::new(move |host: &str, timeout: Duration| {
        let inner = slot.lock_recover().clone();
        inner(host, timeout)
    })
}

#[cfg(test)]
mod tests {
    use super::Undo;
    use std::cell::RefCell;

    #[test]
    /// Undoing in registration order would overlap later listeners or jobs with the earlier
    /// ones' old state, and one failed step must not stop the rest.
    fn failure_runs_every_undo_in_reverse() {
        let order = RefCell::new(Vec::new());
        let mut undo = Undo::default();
        undo.push(|| {
            order.borrow_mut().push("edge");
            Ok(())
        });
        undo.push(|| {
            order.borrow_mut().push("listeners");
            Err("port busy".to_string())
        });
        assert_eq!(undo.check(Ok::<_, String>(7)), Ok(7));
        assert!(order.borrow().is_empty());
        undo.push(|| {
            order.borrow_mut().push("cluster");
            Ok(())
        });

        let error = undo
            .check(Err::<(), _>("raft failed".to_string()))
            .unwrap_err();
        assert_eq!(*order.borrow(), ["cluster", "listeners", "edge"]);
        assert_eq!(
            error,
            "raft failed; restoring the previous configuration also failed: port busy"
        );
        assert!(undo.check(Err::<(), _>("again".to_string())).is_err());
        assert_eq!(order.borrow().len(), 3);
    }

    #[test]
    /// DNS, Raft and the dashboard each take a port another leaves in the same change and any two
    /// trade ports; a change that fails leaves every port where it was.
    fn ports_move_between_dns_raft_and_the_dashboard() {
        use super::{Reopen, RestartHook};
        use onetdns_config::Config;
        use std::net::SocketAddr;
        use std::sync::{Arc, Mutex};

        type Bound = Arc<Mutex<Vec<(&'static str, SocketAddr)>>>;
        let bound: Bound = Arc::default();
        // Binds the ports `ports` gives for `owner`, refusing one another holds.
        let hook = |owner: &'static str, ports: fn(&Config) -> Vec<SocketAddr>| {
            let bound = bound.clone();
            let hook: RestartHook = Arc::new(move |cfg: &Config| {
                let mut bound = bound.lock().unwrap();
                let wanted = ports(cfg);
                let taken = |(holder, held): &&(&str, SocketAddr)| {
                    *holder != owner
                        && wanted
                            .iter()
                            .any(|port| onetdns_config::bind_overlap(*port, *held))
                };
                if let Some((holder, held)) = bound.iter().find(taken) {
                    return Err(format!(
                        "{owner} could not bind {held}, which {holder} holds"
                    ));
                }
                bound.retain(|(holder, _)| *holder != owner);
                bound.extend(wanted.into_iter().map(|port| (owner, port)));
                Ok(())
            });
            hook
        };
        let reopen = Reopen {
            listeners: Some(hook("dns", |cfg| {
                cfg.dns_listen_addrs()
                    .0
                    .into_iter()
                    .map(|(addr, _)| addr)
                    .collect()
            })),
            raft: Some(hook("raft", |cfg| cfg.raft_addr().into_iter().collect())),
            lease_sync: None,
            rebind: Some(hook("dashboard", |cfg| {
                cfg.dashboard_addrs().map(|(addr, _)| addr).collect()
            })),
        };
        let port = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        let config = |dns: u16, raft: u16, dashboard: u16| Config {
            listen: vec![port(dns)],
            do_udp: false,
            cluster_raft: true,
            cluster_raft_listen: Some(port(raft).to_string()),
            control_listen: Some(port(dashboard)),
            ..Config::default()
        };
        let held = || {
            let mut held = bound.lock().unwrap().clone();
            held.sort();
            held
        };
        let holding = |dns: u16, raft: u16, dashboard: u16| {
            let mut holding = vec![
                ("dashboard", port(dashboard)),
                ("dns", port(dns)),
                ("raft", port(raft)),
            ];
            holding.sort();
            holding
        };

        let mut previous = config(1, 2, 3);
        for hook in [&reopen.listeners, &reopen.raft, &reopen.rebind] {
            hook.as_ref().unwrap()(&previous).unwrap();
        }
        for ((dns, raft, dashboard), why) in [
            ((2, 4, 3), "DNS 가 Raft 가 떠난 포트를 열지 못했습니다"),
            ((2, 3, 5), "Raft 가 관리 서버가 떠난 포트를 열지 못했습니다"),
            ((3, 2, 5), "DNS 와 Raft 가 포트를 맞바꾸지 못했습니다"),
            ((3, 5, 2), "Raft 와 관리 서버가 포트를 맞바꾸지 못했습니다"),
            ((2, 5, 3), "DNS 와 관리 서버가 포트를 맞바꾸지 못했습니다"),
        ] {
            let next = config(dns, raft, dashboard);
            let applied = reopen.run(&previous, &next, &mut super::Undo::default());
            assert_eq!(applied, Ok(()), "{why}");
            assert_eq!(held(), holding(dns, raft, dashboard), "{why}");
            previous = next;
        }

        bound.lock().unwrap().push(("outside", port(9)));
        let failed = reopen.run(&previous, &config(5, 9, 3), &mut super::Undo::default());
        assert_eq!(
            failed,
            Err("raft could not bind 127.0.0.1:9, which outside holds".to_string()),
            "다른 프로그램이 쥔 포트를 열었거나, 되돌리는 단계가 실패했습니다"
        );
        let mut before = holding(2, 5, 3);
        before.push(("outside", port(9)));
        before.sort();
        assert_eq!(held(), before, "실패한 변경이 포트를 되돌리지 않았습니다");
    }

    #[test]
    /// Unset, the directory goes beside the config file and may fail to open; named, it must open;
    /// empty turns it off.
    fn the_query_log_directory_defaults_beside_the_config_file() {
        use std::path::{Path, PathBuf};

        let store = |dir: Option<&str>, config: Option<&str>| {
            let mut cfg = onetdns_config::Config::default();
            cfg.querylog_dir = dir.map(PathBuf::from);
            super::querylog_store(&cfg, config.map(Path::new)).map(|opts| (opts.dir, opts.optional))
        };
        let config = Some("/etc/onetdns/OnetDNS.toml");
        assert_eq!(
            store(None, config),
            Some((PathBuf::from("/etc/onetdns/querylog"), true))
        );
        assert_eq!(
            store(Some("/srv/log"), config),
            Some((PathBuf::from("/srv/log"), false))
        );
        assert_eq!(store(Some(""), config), None);
        assert_eq!(store(None, None), None, "설정 파일이 없는데 폴더를 정했다");
    }

    #[test]
    /// Closing the store would leave what is stored on disk past the retention period.
    fn the_store_stays_open_with_the_query_log_off() {
        let mut cfg = onetdns_config::Config::default();
        cfg.querylog = false;
        let config = std::path::Path::new("/etc/onetdns/OnetDNS.toml");
        assert!(super::querylog_store(&cfg, Some(config)).is_some());
    }
}
