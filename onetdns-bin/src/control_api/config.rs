//! Management API: reads, edits, and applies the config file.

use super::*;
use crate::config::{
    conditional_hot_reload_keys, config_changed_keys, config_status_json,
    normalize_config_for_comparison, saved_config, saved_config_etag, service_restart_keys,
    ConfigApplyMode, SavedText,
};
use onetdns_control::FilterApply;

use crate::config::edit::{
    edit_config_keys, json_to_toml_literal, materialize_mode_acl_patch, merge_config_snippet,
    validate_config_patch_values,
};

impl ControlDeps {
    /// Checks a snippet merged into the current text without applying it.
    pub(super) fn config_validate(&self, toml: &str) -> Result<(), String> {
        let startup = self.cfg_text.clone().unwrap_or_default();
        let current = current_config_text(self.config_path.as_deref(), &startup)?;
        let merged = merge_config_snippet(&current, toml)?;
        let cfg = onetdns_config::Config::from_toml_str(&merged).map_err(|e| e.to_string())?;
        runtime_preflight(&cfg)?;
        crate::zones::check_zone_files(&cfg)
    }

    pub(super) fn config_diff(&self, proposed: &str) -> Result<String, String> {
        let startup = self.cfg_text.clone().unwrap_or_default();
        let current = current_config_text(self.config_path.as_deref(), &startup)?;
        let proposed = merge_config_snippet(&current, proposed)?;
        change_report(&self.runtime_cfg.load(), &current, &proposed)
    }

    pub(super) fn config_set_diff(&self, body: &str) -> Result<String, String> {
        let startup = self.cfg_text.clone().unwrap_or_default();
        let pairs = config_patch(body)?;
        let current = current_config_text(self.config_path.as_deref(), &startup)?;
        let proposed = apply_config_patch(&current, &pairs)?;
        change_report(&self.runtime_cfg.load(), &current, &proposed)
    }

    pub(super) fn config_apply(&self, toml: &str) -> Result<String, String> {
        let result = self.edit_config(|text| merge_config_snippet(text, toml))?;
        onetdns_core::info!(
            event = "config.patch_applied",
            mode = result.mode.as_str(),
            changed = result.changed.len(),
            keys = ?result.changed,
            "Applied configuration changes"
        );
        Ok(format!("{{\"applied\":true,{}}}", result.json_fields()))
    }

    pub(super) fn config_set(&self, body: &str, apply: FilterApply) -> Result<String, String> {
        let pairs = config_patch(body)?;
        let result = self.edit_config_with(apply, |text| apply_config_patch(text, &pairs))?;
        let keys: Vec<String> = pairs
            .iter()
            .map(|(k, _)| onetdns_core::json::escape(k))
            .collect();
        let changed_keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
        onetdns_core::info!(
            event = "config.keys_applied",
            count = pairs.len(),
            mode = result.mode.as_str(),
            keys = ?changed_keys,
            "Applied configuration setting"
        );
        Ok(format!(
            "{{\"applied\":true,{},\"keys\":[{}]}}",
            result.json_fields(),
            keys.join(",")
        ))
    }

    pub(super) fn config_schema(&self) -> String {
        let keys = || onetdns_config::KEYS.iter().map(|key| key.name);
        let list: Vec<String> = keys().map(onetdns_core::json::escape).collect();
        // Uses the rule applying uses, or the dashboard would call a restarting key hot.
        let conditional_keys = conditional_hot_reload_keys(&self.runtime_cfg.load());
        let hot: Vec<String> = keys()
            .filter(|key| keys::is_hot(key) && !conditional_keys.contains(key))
            .map(onetdns_core::json::escape)
            .collect();
        let conditional: Vec<String> = conditional_keys
            .iter()
            .map(|key| onetdns_core::json::escape(key))
            .collect();
        format!(
            "{{\"count\":{},\"keys\":[{}],\"hot_reload_keys\":[{}],\"conditional_hot_reload_keys\":[{}],\"fields\":{},\"note\":\"Settings in hot_reload_keys apply without restarting the DNS service. Settings in conditional_hot_reload_keys can restart it under the current configuration; for example, while a client has dedicated upstream DNS servers, a change that rebuilds the resolver chain restarts the service. /v1/config/diff and /v1/config/set/diff report what a specific change does.\"}}",
            list.len(),
            list.join(","),
            hot.join(","),
            conditional.join(","),
            onetdns_config::schema::schema_json()
        )
    }

    pub(super) fn config_rollback(&self) -> Result<String, String> {
        let snapshot = self.config_prev.lock_recover().clone();
        let Some(text) = snapshot else {
            return Err("There is no previous configuration to restore".to_string());
        };
        let result = self.edit_config(|_| Ok(text.as_str().to_owned()))?;
        onetdns_core::info!(
            event = "config.rollback_applied",
            mode = result.mode.as_str(),
            keys = ?result.changed,
            "Restored the previous configuration"
        );
        Ok(format!("{{\"rolled_back\":true,{}}}", result.json_fields()))
    }

    pub(super) fn config_desired(&self) -> onetdns_control::SavedConfig {
        saved_config(self.config_path.as_deref(), &self.runtime_cfg.load())
    }

    pub(super) fn config_etag(&self) -> Option<String> {
        saved_config_etag(self.config_path.as_deref())
    }

    pub(super) fn config_effective(&self) -> String {
        self.runtime_cfg.load().effective_json()
    }

    pub(super) fn config_status(&self) -> String {
        let file = self.config_path.as_deref();
        config_status_json(
            file,
            self.runtime_cfg.load().as_arc(),
            &self.start_failure,
            &self.status_memo,
        )
    }

    /// Applies the saved file. When it already runs, re-reads the certificate files, which can be
    /// renewed without a change to any key.
    pub(super) fn config_reload(&self) -> Result<String, String> {
        let mut result = self.edit_config(|text| Ok(text.to_string()))?;
        let slots = self.tls_slot_handle.lock_recover().clone();
        if let Some(slots) = slots.filter(|_| result.mode == ConfigApplyMode::NoChange) {
            let swapped = slots.refresh_certificate_files(&self.runtime_cfg.load())?;
            if !swapped.is_empty() {
                result = ConfigApplyResult {
                    mode: ConfigApplyMode::HotReload,
                    changed: swapped.into_iter().map(str::to_string).collect(),
                };
            }
        }
        onetdns_core::info!(
            event = "config.file_applied",
            mode = result.mode.as_str(),
            keys = ?result.changed,
            "Applied the saved configuration file"
        );
        Ok(format!(
            "{{\"accepted\":{},{}}}",
            result.mode != ConfigApplyMode::NoChange,
            result.json_fields()
        ))
    }
}

/// Without a config file, the text read at startup.
fn current_config_text(
    path: Option<&std::path::Path>,
    startup: &onetdns_core::SecretString,
) -> Result<SavedText, String> {
    match path {
        Some(p) => SavedText::read(p).map_err(|e| {
            format!(
                "Could not read the current configuration file ({}): {e}",
                p.display()
            )
        }),
        None => Ok(SavedText::started(startup.clone())),
    }
}

/// Shared by apply and preview, so a preview judges the same keys.
fn config_patch(body: &str) -> Result<Vec<(String, onetdns_core::json::Json)>, String> {
    let onetdns_core::json::Json::Obj(mut pairs) = onetdns_core::json::parse(body)
        .map_err(|_| "Could not parse the JSON request body".to_string())?
    else {
        return Err("The request body must be a top-level object of keys and values".to_string());
    };
    materialize_mode_acl_patch(&mut pairs)?;
    validate_config_patch_values(&pairs)?;
    if pairs.is_empty() {
        return Err("No settings to change".to_string());
    }
    Ok(pairs)
}

/// A null value removes the key, returning it to its default.
fn apply_config_patch(
    text: &str,
    pairs: &[(String, onetdns_core::json::Json)],
) -> Result<String, String> {
    let edits = pairs
        .iter()
        .map(|(key, value)| {
            let literal = match value {
                onetdns_core::json::Json::Null => None,
                value => Some(json_to_toml_literal(value)?),
            };
            Ok((key.as_str(), literal))
        })
        .collect::<Result<Vec<_>, String>>()?;
    edit_config_keys(text, &edits)
}

/// Judges a change as applying does, by comparing the whole new config with the running one.
fn change_report(active: &Config, current: &str, proposed: &str) -> Result<String, String> {
    let (added, removed, changed) =
        onetdns_config::Config::diff_toml(current, proposed).map_err(|e| e.to_string())?;
    let proposed_cfg = onetdns_config::Config::from_toml_str(proposed)
        .map_err(|e| format!("Could not parse the settings to change: {e}"))?;
    let proposed_cfg = normalize_config_for_comparison(active, &proposed_cfg);
    let effective = config_changed_keys(active, &proposed_cfg);
    let restart = service_restart_keys(active, &proposed_cfg, &effective);
    let hot: Vec<String> = effective
        .iter()
        .filter(|key| !restart.contains(key))
        .cloned()
        .collect();
    let arr = |v: &[String]| {
        v.iter()
            .map(|k| onetdns_core::json::escape(k))
            .collect::<Vec<_>>()
            .join(",")
    };
    Ok(format!(
        "{{\"added\":[{}],\"removed\":[{}],\"changed\":[{}],\"effective_changed\":[{}],\"hot_reload\":[{}],\"service_restart\":[{}],\"restart_required\":{}}}",
        arr(&added),
        arr(&removed),
        arr(&changed),
        arr(&effective),
        arr(&hot),
        arr(&restart),
        !restart.is_empty()
    ))
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/config.rs"]
mod tests;
