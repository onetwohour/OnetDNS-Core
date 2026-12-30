//! Writes config edits to the file and decides, by the changed keys, whether to swap them in now or
//! start a new generation.

/// The config file used without `--config`.
pub(crate) mod auto;
/// Edits the TOML config file.
pub(crate) mod edit;
/// Per config key: how it is swapped in, whether the cluster shares it, and which fast paths it
/// affects.
pub(crate) mod keys;
/// Checks a config against this machine before use.
pub(crate) mod preflight;
mod status;
mod write_lock;

pub(crate) use status::{
    config_status_json, file_runs, saved_config, saved_config_etag, SavedText, StatusMemo,
};
pub(crate) use write_lock::{config_write_lock, ConfigWriteGuard};

use std::sync::{Arc, Mutex};

use onetdns_config::{BackendKind, Config};

use crate::atomic_file::atomic_write;
use crate::generation::ConfigTextSlot;
use crate::{edge, resolver, zones};
use keys::ApplyGroup;
use preflight::runtime_preflight;

/// Local-only name settings decided below the response cache. Their verdicts are cached, so
/// changing them must clear the cache for the new verdict to show at once.
pub(crate) const LOCAL_ONLY_CONFIG_KEYS: &[&str] = &["domain_needed", "bogus_priv", "empty_zones"];

/// Directly changed groups plus the derived groups they must rebuild.
pub(crate) fn hot_reload_groups(
    previous: &Config,
    next: &Config,
    changed: &[String],
) -> Vec<ApplyGroup> {
    let mut groups = key_groups(changed);
    // The chain reads only the plan, so a changed plan rebuilds the chain whatever key changed.
    // Keys in the forward group, such as the query timeout, also feed the forwarders of stub zones
    // and fallback upstreams.
    if resolver::ChainPlan::new(previous) != resolver::ChainPlan::new(next) {
        groups.push(ApplyGroup::Chain);
    }
    // DNR carries `ddr_name` and the encrypted listeners into DHCP and router advertisements.
    // Those services keep their lease pools when restarted, so the chain stays.
    if edge::edge_service_keys(previous) != edge::edge_service_keys(next) {
        groups.push(ApplyGroup::EdgeServices);
    }
    // An etcd server given by name is reached through the bootstrap servers, for one.
    if zones::source_keys(previous) != zones::source_keys(next) {
        groups.push(ApplyGroup::Authority);
    }
    // The forwarder resolves upstreams given by name through them when it is built.
    if previous.bootstrap != next.bootstrap {
        groups.push(ApplyGroup::Forward);
    }
    // The query log directory deletes what the retention lets go, so its store takes it too.
    if previous.querylog_retention_secs != next.querylog_retention_secs {
        groups.push(ApplyGroup::Persistence);
    }
    groups.sort_unstable();
    groups.dedup();
    groups
}

/// Groups the changed keys pull in through the key table and group dependencies; the chain plan is
/// not compared.
fn key_groups(changed: &[String]) -> Vec<ApplyGroup> {
    let mut groups = changed
        .iter()
        .filter_map(|key| keys::hot_group(key))
        .flat_map(|group| [Some(group), group.also_rebuilds()])
        .flatten()
        .collect::<Vec<_>>();
    groups.sort_unstable();
    groups.dedup();
    groups
}

pub(crate) fn backend_uses_forward(backend: BackendKind) -> bool {
    matches!(backend, BackendKind::Forward | BackendKind::Split)
}

/// `plan_inputs`: keys of other groups the plan reads, from `ChainPlan::other_group_inputs`.
fn rebuilds_chain(key: &str, plan_inputs: &[&str]) -> bool {
    plan_inputs.contains(&key) || key_groups(&[key.to_string()]).contains(&ApplyGroup::Chain)
}

/// Changed keys that take effect only after a service restart; empty means all of them hot-swap.
/// Hot apply and the change preview share this one verdict; a separate preview verdict would
/// announce a restarting change as hot.
///
/// With client upstream routes, a change that rebuilds the chain restarts: each route's chain wraps
/// the shared layers and is built once at generation start, never swapped, so rebuilding only the
/// default chain would leave those clients on the old cache size or validation settings. When the
/// key that triggered the rebuild cannot be singled out, a restart is still needed, so every
/// changed key is listed.
pub(crate) fn service_restart_keys(
    current: &Config,
    proposed: &Config,
    changed: &[String],
) -> Vec<String> {
    let mut restart: Vec<String> = changed
        .iter()
        .filter(|key| !keys::swappable(key, current, proposed))
        .cloned()
        .collect();
    let routes = keys::has_client_routes(current) || keys::has_client_routes(proposed);
    if routes && hot_reload_groups(current, proposed, changed).contains(&ApplyGroup::Chain) {
        let mut inputs = resolver::ChainPlan::new(current).other_group_inputs();
        inputs.extend(resolver::ChainPlan::new(proposed).other_group_inputs());
        let rebuilding: Vec<String> = changed
            .iter()
            .filter(|key| rebuilds_chain(key, &inputs))
            .cloned()
            .collect();
        restart.extend(if rebuilding.is_empty() {
            changed.to_vec()
        } else {
            rebuilding
        });
        restart.sort();
        restart.dedup();
    }
    restart
}

/// Keys the table marks hot that can still restart under the current config, so the dashboard can
/// warn before applying. Derived from the same rules as `service_restart_keys`: every key whose
/// single change could restart under the current config is included. Keys like `clients`, whose
/// effect depends on the new value, are always included.
pub(crate) fn conditional_hot_reload_keys(now: &Config) -> Vec<&'static str> {
    let routes = keys::has_client_routes(now);
    let inputs = resolver::ChainPlan::new(now).other_group_inputs();
    keys::hot_keys()
        .filter(|key| {
            keys::may_need_new_generation(key, now) || (routes && rebuilds_chain(key, &inputs))
        })
        .collect()
}

#[derive(Clone)]
pub(crate) struct ChainRebuild {
    pub(crate) chain: Arc<resolver::DefaultChain>,
    /// Read by the query handler.
    pub(crate) slot: crate::native::ResolverSlot,
}

/// Restarts a generation-owned side task with a new config.
pub(crate) type RestartHook = Arc<dyn Fn(&Config) -> Result<(), String> + Send + Sync>;

/// Stops the running task and starts its successor; that cannot fail.
pub(crate) type Start = Box<dyn FnOnce() + Send>;

/// Makes everything a restart with a new config needs that can fail. The running task goes on until
/// the returned start is called, which an apply does once nothing can undo it any more.
pub(crate) type StagedRestart = Arc<dyn Fn(&Config) -> Result<Start, String> + Send + Sync>;

/// Handles of the tasks to restart on a config change. The code that fills them runs late in
/// generation start, but hot apply is built before that, so empty slots are taken first and filled
/// later; a hot apply arriving before a slot is filled skips that task.
#[derive(Clone, Default)]
pub(crate) struct RestartHooks {
    pub(crate) chain: Arc<Mutex<Option<ChainRebuild>>>,
    /// Reopens the control listen address.
    pub(crate) control: Arc<Mutex<Option<RestartHook>>>,
    /// Restarts secondary zone refresh and upkeep of the published catalog.
    pub(crate) zone_transfer: Arc<Mutex<Option<StagedRestart>>>,
    /// Restarts DHCP lease sync.
    pub(crate) lease_sync: Arc<Mutex<Option<RestartHook>>>,
    pub(crate) raft: Arc<Mutex<Option<RestartHook>>>,
    pub(crate) zsk_rollover: Arc<Mutex<Option<StagedRestart>>>,
    /// Starts the jobs only one process may run: list refresh, DNSSEC re-signing, ACME renewal and
    /// the upstream statistics writer.
    pub(crate) singletons: Arc<Mutex<Option<RestartHook>>>,
    /// Matches listen addresses to the config; addresses with unchanged config are left alone.
    pub(crate) listeners: Arc<Mutex<Option<RestartHook>>>,
}

/// Puts the task in the slot and runs it once with the current config. The slot stays locked while
/// it runs, so hot apply cannot restart the same task concurrently.
pub(crate) fn install_restart(
    slot: &Mutex<Option<RestartHook>>,
    hook: RestartHook,
    cfg: &Config,
) -> Result<(), String> {
    use onetdns_core::MutexExt;
    let mut installed = slot.lock_recover();
    installed.insert(hook)(cfg)
}

pub(crate) type HotConfigApply =
    Arc<dyn Fn(&Config, &[String]) -> Result<(bool, Vec<String>), String> + Send + Sync + 'static>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigApplyMode {
    NoChange,
    /// Swapped in without a restart.
    HotReload,
    /// Needs a restart.
    ServiceRestart,
    /// Saved, but this node could not run it for the reason given; the configuration that ran
    /// last keeps serving.
    NotRunning(String),
}

impl ConfigApplyMode {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::NoChange => "no_change",
            Self::HotReload => "hot_reload",
            Self::ServiceRestart => "service_restart",
            Self::NotRunning(_) => "not_running",
        }
    }

    pub(crate) fn restart_required(&self) -> bool {
        matches!(self, Self::ServiceRestart)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ConfigApplyResult {
    pub(crate) mode: ConfigApplyMode,
    pub(crate) changed: Vec<String>,
}

impl ConfigApplyResult {
    pub(crate) fn json_fields(&self) -> String {
        let changed = self
            .changed
            .iter()
            .map(|key| onetdns_core::json::escape(key))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "\"mode\":\"{}\",\"restart_required\":{},\"reloading\":{},\"changed\":[{}]",
            self.mode.as_str(),
            self.mode.restart_required(),
            self.mode.restart_required(),
            changed
        )
    }
}

pub(crate) fn changed_config_keys(current: &str, proposed: &str) -> Result<Vec<String>, String> {
    let (added, removed, changed) =
        onetdns_config::Config::diff_toml(current, proposed).map_err(|e| e.to_string())?;
    let mut keys = Vec::with_capacity(added.len() + removed.len() + changed.len());
    keys.extend(added);
    keys.extend(removed);
    keys.extend(changed);
    keys.sort();
    keys.dedup();
    Ok(keys)
}

/// Who asked for a config edit, which decides what may refuse it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditOrigin {
    /// A request to this node, refused unless this machine can run the result.
    Request,
    /// The state the cluster agreed on: an entry it committed, or a request it did not take being
    /// undone. Refusing a committed entry would stop Raft here, and every restart would stop at the
    /// same entry. So a node saves it whenever the text reads back, even when it does not fit this
    /// node's own settings or this node cannot run it, and keeps serving the configuration that ran
    /// last.
    Cluster,
}

/// Saves what `edit` returns and puts the saved file into effect, hot or through a new generation
/// as the keys require. The file can hold changes that are not running yet, made outside the API:
/// they take effect with the edit, also when the edit itself changes nothing.
pub(crate) fn apply_config_edit_smart(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    applied: &ConfigTextSlot,
    reload: &Arc<std::sync::atomic::AtomicBool>,
    hot_apply: &HotConfigApply,
    edit: impl FnOnce(&str) -> Result<String, String>,
) -> Result<ConfigApplyResult, String> {
    let _write_guard = config_write_lock().lock();
    apply_config_edit_smart_locked(
        path,
        prev,
        applied,
        reload,
        hot_apply,
        EditOrigin::Request,
        edit,
    )
}

/// With the config write lock already held.
pub(crate) fn apply_config_edit_smart_locked(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    applied: &ConfigTextSlot,
    reload: &Arc<std::sync::atomic::AtomicBool>,
    hot_apply: &HotConfigApply,
    origin: EditOrigin,
    edit: impl FnOnce(&str) -> Result<String, String>,
) -> Result<ConfigApplyResult, String> {
    use onetdns_core::MutexExt;
    let Some(p) = path else {
        return Err(
            "There is no configuration file path; the current configuration exists only in memory"
                .to_string(),
        );
    };
    let current =
        onetdns_core::SecretString::from(Config::read_text(p).map_err(|e| e.to_string())?);
    let new_text = onetdns_core::SecretString::from(edit(&current)?);
    let decoded = Config::from_toml_str_unvalidated(&new_text)
        .map_err(|e| format!("The changed configuration is invalid: {e}"))?;
    let new_cfg = match decoded.validate() {
        Ok(()) => Ok(decoded),
        // Agreed values passed the leader's validation, so here they fail only with this node's
        // own settings.
        Err(e) if origin == EditOrigin::Cluster => Err(format!(
            "The agreed configuration does not fit this node's own settings: {e}"
        )),
        Err(e) => return Err(format!("The changed configuration is invalid: {e}")),
    };
    let changed = changed_config_keys(&current, &new_text)?;
    let edited = !changed.is_empty();
    if edited {
        if let (EditOrigin::Request, Ok(cfg)) = (origin, &new_cfg) {
            // Same check as the validate API; letting it through would save a config the server
            // cannot start with after the next restart.
            runtime_preflight(cfg)
                .map_err(|e| format!("The changed configuration is invalid: {e}"))?;
        }
        write_config_text(p, &new_text, &current)?;
    }
    let (mode, effective_changed) = match new_cfg.and_then(|cfg| hot_apply(&cfg, &changed)) {
        Ok((true, effective_changed)) if !edited && effective_changed.is_empty() => {
            return Ok(ConfigApplyResult {
                mode: ConfigApplyMode::NoChange,
                changed: effective_changed,
            });
        }
        Ok((true, effective_changed)) => (ConfigApplyMode::HotReload, effective_changed),
        Ok((false, effective_changed)) => {
            crate::threads::raise(reload);
            (ConfigApplyMode::ServiceRestart, effective_changed)
        }
        Err(error) if origin == EditOrigin::Cluster => {
            (ConfigApplyMode::NotRunning(error), changed)
        }
        Err(error) if !edited => return Err(error),
        Err(error) => {
            let restore = atomic_write(p, current.as_bytes())
                .map_err(|e| format!("{error}; restoring the configuration file also failed: {e}"));
            return match restore {
                Ok(()) => Err(error),
                Err(combined) => Err(combined),
            };
        }
    };
    // A rollback undoes the last change of the file, or of what runs when the file stayed.
    let undo = if edited {
        Some(current)
    } else {
        applied.lock_recover().clone()
    };
    *prev.lock_recover() = undo;
    if mode == ConfigApplyMode::HotReload {
        *applied.lock_recover() = Some(new_text);
    }
    Ok(ConfigApplyResult {
        mode,
        changed: effective_changed,
    })
}

/// Untouched keys stay; overwriting the whole file would lose other settings.
pub(crate) fn apply_config_edit(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    reload: &Arc<std::sync::atomic::AtomicBool>,
    edit: impl FnOnce(&str) -> Result<String, String>,
) -> Result<(), String> {
    let _write_guard = config_write_lock().lock();
    apply_config_edit_locked(path, prev, reload, edit)
}

/// With the config write lock already held.
pub(crate) fn apply_config_edit_locked(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    reload: &Arc<std::sync::atomic::AtomicBool>,
    edit: impl FnOnce(&str) -> Result<String, String>,
) -> Result<(), String> {
    use onetdns_core::MutexExt;
    let Some(p) = path else {
        return Err(
            "There is no configuration file path; the current configuration exists only in memory"
                .to_string(),
        );
    };
    let current =
        onetdns_core::SecretString::from(Config::read_text(p).map_err(|e| e.to_string())?);
    let new_text = onetdns_core::SecretString::from(edit(&current)?);
    onetdns_config::Config::from_toml_str(&new_text)
        .map_err(|e| format!("The changed configuration is invalid: {e}"))?;
    write_config_text(p, &new_text, &current)?;
    *prev.lock_recover() = Some(current);
    crate::threads::raise(reload);
    Ok(())
}

/// Saves `new_text` over `current`, the file's text. A failure leaves the file as it was, so the
/// next start does not apply a change the caller reported as failed ([`write_over`]).
///
/// [`write_over`]: crate::atomic_file::write_over
pub(crate) fn write_config_text(
    p: &std::path::Path,
    new_text: &str,
    current: &str,
) -> Result<(), String> {
    crate::atomic_file::write_over(p, new_text.as_bytes(), Some(current.as_bytes()))
}

/// Serializes changes to the running config.
pub(crate) fn runtime_config_update_lock() -> &'static Mutex<()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Fills in the defaults a start fills in, so a config applied runs as it would after a restart and
/// unchanged values do not look changed.
pub(crate) fn normalize_config_for_comparison(runtime: &Config, desired: &Config) -> Config {
    let mut normalized = desired.clone();
    // A process running no dashboard was started without one.
    if normalized.control_listen.is_none() && runtime.control_listen.is_some() {
        normalized.control_listen = auto::default_control_listen();
    }
    normalized
}

/// Sorted.
pub(crate) fn config_changed_keys(runtime: &Config, desired: &Config) -> Vec<String> {
    let mut changed: Vec<String> = keys::changed_keys(runtime, desired)
        .map(str::to_string)
        .collect();
    changed.sort_unstable();
    changed
}

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;
