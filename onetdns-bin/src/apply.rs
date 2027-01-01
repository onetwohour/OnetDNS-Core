pub(crate) mod preflight;
mod status;

pub(crate) use status::{
    config_status_json, file_runs, saved_config_etag, write_saved_config, SavedText, StartFailure,
    StartFailureSlot, StatusMemo,
};

use std::sync::Arc;

use onetdns_config::effects::{self, ApplyGroup};
use onetdns_config::write_lock::config_write_lock;
use onetdns_config::Config;
use onetdns_core::fs::atomic_write;
use onetdns_core::signal::Signal;

use crate::apply::preflight::runtime_preflight;
use crate::config::{auto, write_config_text, ConfigTextSlot};
use crate::edge;

pub(crate) fn hot_reload_groups(
    previous: &Config,
    next: &Config,
    changed: &[String],
) -> Vec<ApplyGroup> {
    let mut groups = key_groups(changed);
    // Compares plans, as keys of other groups feed the chain too.
    if onetdns_resolver::ChainPlan::new(previous) != onetdns_resolver::ChainPlan::new(next) {
        groups.push(ApplyGroup::Chain);
    }
    // DNR carries `ddr_name` and the encrypted listeners into DHCP and advertisements.
    if edge::edge_service_keys(previous) != edge::edge_service_keys(next) {
        groups.push(ApplyGroup::EdgeServices);
    }
    // A source given by name is reached through the bootstrap servers.
    if onetdns_zones::source_keys(previous) != onetdns_zones::source_keys(next) {
        groups.push(ApplyGroup::Authority);
    }
    // Upstreams given by name are resolved through these.
    if previous.bootstrap != next.bootstrap {
        groups.push(ApplyGroup::Forward);
    }
    // The query log directory deletes by the retention too.
    if previous.querylog_retention_secs != next.querylog_retention_secs {
        groups.push(ApplyGroup::Persistence);
    }
    groups.sort_unstable();
    groups.dedup();
    groups
}

fn key_groups(changed: &[String]) -> Vec<ApplyGroup> {
    let mut groups = changed
        .iter()
        .filter_map(|key| effects::hot_group(key))
        .flat_map(|group| [Some(group), group.also_rebuilds()])
        .flatten()
        .collect::<Vec<_>>();
    groups.sort_unstable();
    groups.dedup();
    groups
}

pub(crate) fn service_restart_keys(changed: &[String]) -> Vec<String> {
    let restarting = changed.iter().filter(|key| !effects::is_hot(key));
    restarting.cloned().collect()
}

pub(crate) type HotConfigApply =
    Arc<dyn Fn(&Config, &[String]) -> Result<(bool, Vec<String>), String> + Send + Sync + 'static>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigApplyMode {
    NoChange,
    HotReload,
    ServiceRestart,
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
        format!(
            "\"mode\":\"{}\",\"restart_required\":{},\"reloading\":{},\"changed\":{}",
            self.mode.as_str(),
            self.mode.restart_required(),
            self.mode.restart_required(),
            onetdns_core::json::strings(&self.changed)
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditOrigin {
    Request,
    /// Refusing a committed entry would stop Raft here, again at every restart.
    Cluster,
}

/// Also applies changes made to the file outside the API.
pub(crate) fn apply_config_edit_smart(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    applied: &ConfigTextSlot,
    reload: &Signal,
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

pub(crate) fn apply_config_edit_smart_locked(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    applied: &ConfigTextSlot,
    reload: &Signal,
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
        Err(e) if origin == EditOrigin::Cluster => Err(format!(
            "The agreed configuration does not fit this node's own settings: {e}"
        )),
        Err(e) => return Err(format!("The changed configuration is invalid: {e}")),
    };
    let changed = changed_config_keys(&current, &new_text)?;
    let edited = !changed.is_empty();
    if edited {
        if let (EditOrigin::Request, Ok(cfg)) = (origin, &new_cfg) {
            // Otherwise it could save a config the next start cannot run.
            runtime_preflight(cfg)
                .map_err(|e| format!("The changed configuration is invalid: {e}"))?;
        }
        write_config_text(p, &new_text)?;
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
            reload.raise();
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

/// So that values the file leaves unset do not look changed.
pub(crate) fn normalize_config_for_comparison(runtime: &Config, desired: &Config) -> Config {
    let mut normalized = desired.clone();
    // A process running no dashboard was started without one.
    if normalized.control_listen.is_none() && runtime.control_listen.is_some() {
        normalized.control_listen = auto::default_control_listen();
    }
    normalized
}

pub(crate) fn config_changed_keys(runtime: &Config, desired: &Config) -> Vec<String> {
    let mut changed: Vec<String> = effects::changed_keys(runtime, desired)
        .map(str::to_string)
        .collect();
    changed.sort_unstable();
    changed
}

#[cfg(test)]
#[path = "../tests/unit/apply.rs"]
mod tests;
