//! Whether the config file holds the settings that run.

use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use onetdns_config::Config;
use onetdns_control::SavedConfig;
use onetdns_core::{MutexExt, SecretString};

use super::{
    conditional_hot_reload_keys, config_changed_keys, normalize_config_for_comparison,
    service_restart_keys,
};
use crate::generation::StartFailureSlot;

/// The config text as a request that does not edit it holds it. Such requests take turns for as
/// long as they hold the text: each also holds the config it builds from the text, which its
/// request memory does not count and nothing bounds, so one at a time keeps that to one config's
/// worth however many arrive at once. Edits take the config write lock instead, so a run of reads
/// cannot hold them up.
pub(crate) struct SavedText {
    text: SecretString,
    _turn: MutexGuard<'static, ()>,
}

impl SavedText {
    fn turn() -> MutexGuard<'static, ()> {
        static TURN: Mutex<()> = Mutex::new(());
        TURN.lock_recover()
    }

    /// Reads the file at `path` once the requests before have let their text go.
    pub(crate) fn read(path: &std::path::Path) -> Result<Self, String> {
        let turn = Self::turn();
        let text = Config::read_text(path).map_err(|error| error.to_string())?;
        Ok(Self {
            text: SecretString::from(text),
            _turn: turn,
        })
    }

    /// `text`, for a server that started without a config file.
    pub(crate) fn started(text: SecretString) -> Self {
        let turn = Self::turn();
        Self { text, _turn: turn }
    }
}

impl Deref for SavedText {
    type Target = SecretString;

    fn deref(&self) -> &SecretString {
        &self.text
    }
}

/// The config as written in the file, tagged with the text it was read from.
pub(crate) fn saved_config(path: Option<&std::path::Path>, runtime: &Config) -> SavedConfig {
    let Some(path) = path else {
        return SavedConfig {
            json: runtime.effective_json(),
            etag: None,
        };
    };
    let invalid = |error: &str| {
        format!(
            "{{\"_valid\":false,\"_source\":\"disk\",\"_error\":{}}}",
            onetdns_core::json::escape(error)
        )
    };
    match SavedText::read(path) {
        Ok(text) => SavedConfig {
            json: Config::from_toml_str(&text).map_or_else(
                |error| invalid(&error.to_string()),
                |config| config.effective_json(),
            ),
            etag: Some(onetdns_control::config_etag(&text)),
        },
        Err(error) => SavedConfig {
            json: invalid(&error),
            etag: None,
        },
    }
}

/// The tag `saved_config` gives the file as it is now.
pub(crate) fn saved_config_etag(path: Option<&std::path::Path>) -> Option<String> {
    let text = SavedText::read(path?).ok()?;
    Some(onetdns_control::config_etag(&text))
}

/// Keys applying the file would change, and those among them that restart the service. Normalized
/// like the file-apply path and judged by `service_restart_keys`, so what the dashboard asks before
/// applying matches the actual result.
fn config_changed_keys_for_status(
    runtime: &Config,
    desired: &Config,
) -> (Vec<String>, Vec<String>) {
    let desired = normalize_config_for_comparison(runtime, desired);
    let changed = config_changed_keys(runtime, &desired);
    let restart = service_restart_keys(runtime, &desired, &changed);
    (changed, restart)
}

/// The keys applying the file would change, and those that restart the service.
type Pending = Result<(Vec<String>, Vec<String>), String>;

fn pending(text: &str, runtime: &Config) -> Pending {
    let desired = Config::from_toml_str(text).map_err(|error| error.to_string())?;
    Ok(config_changed_keys_for_status(runtime, &desired))
}

/// The last status, kept while the running config and the file's text stay the same.
#[derive(Default)]
pub(crate) struct StatusMemo(Mutex<Option<Judged>>);

struct Judged {
    /// Keeps the old config's allocation, so a new config cannot take its address and pass for it.
    runtime: Weak<Config>,
    etag: String,
    pending: Pending,
}

impl StatusMemo {
    /// `pending` for `text`, whose tag is `etag`.
    fn pending(&self, text: &str, etag: &str, runtime: &Arc<Config>) -> Pending {
        let same = |found: &&Judged| {
            found.etag == etag && std::ptr::eq(found.runtime.as_ptr(), Arc::as_ptr(runtime))
        };
        if let Some(found) = self.0.lock_recover().as_ref().filter(same) {
            return found.pending.clone();
        }
        let pending = pending(text, runtime);
        *self.0.lock_recover() = Some(Judged {
            runtime: Arc::downgrade(runtime),
            etag: etag.to_owned(),
            pending: pending.clone(),
        });
        pending
    }
}

/// Whether the file and the running config diverge, plus the keys that could restart under the
/// current config. The dashboard polls this. The key classification depends on the current config,
/// client routes for example, so it travels here to follow config changes made after the page
/// opened. `etag` is the tag of the file, as its `ETag` header has it. `start_error` is why the
/// file as it is now did not start. `failed` is locked only to compare texts, since a generation
/// becoming ready waits for it.
pub(crate) fn config_status_json(
    path: Option<&std::path::Path>,
    runtime: &Arc<Config>,
    failed: &StartFailureSlot,
    memo: &StatusMemo,
) -> String {
    use onetdns_core::json::escape;
    let list = |keys: &[String]| keys.iter().map(|key| escape(key)).collect::<Vec<_>>();
    let conditional: Vec<String> = conditional_hot_reload_keys(runtime)
        .into_iter()
        .map(escape)
        .collect();
    let mut start_error = "null".to_string();
    let mut etag = "null".to_string();
    let (source, outcome) = match path {
        None => ("runtime", Ok((Vec::new(), Vec::new()))),
        Some(path) => (
            "disk",
            SavedText::read(path).and_then(|text| {
                let tag = onetdns_control::config_etag(&text);
                etag = escape(&format!("\"{tag}\""));
                if let Some(failure) = failed.lock_recover().as_ref() {
                    if failure.text == *text {
                        start_error = escape(&failure.error);
                    }
                }
                memo.pending(&text, &tag, runtime)
            }),
        ),
    };
    match outcome {
        Ok((changed, restart)) => format!(
            "{{\"in_sync\":{},\"source\":\"{source}\",\"etag\":{etag},\"changed_keys\":[{}],\"service_restart\":[{}],\"restart_required\":{},\"conditional_hot_reload_keys\":[{}],\"start_error\":{start_error}}}",
            changed.is_empty(),
            list(&changed).join(","),
            list(&restart).join(","),
            !restart.is_empty(),
            conditional.join(",")
        ),
        Err(error) => format!(
            "{{\"in_sync\":false,\"source\":\"{source}\",\"etag\":{etag},\"error\":{},\"changed_keys\":[],\"service_restart\":[],\"restart_required\":false,\"conditional_hot_reload_keys\":[{}],\"start_error\":null}}",
            escape(&error),
            conditional.join(",")
        ),
    }
}

/// Refuses unless the config file holds the settings that run. Restarting into another version
/// starts from the file, and a file that never ran here can keep that version from starting: it
/// would then be blamed and reverted, and the reverted one would fail on the same file.
pub(crate) fn file_runs(path: Option<&std::path::Path>, runtime: &Config) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let (changed, _) = SavedText::read(path)
        .and_then(|text| pending(&text, runtime))
        .map_err(|error| {
            format!("Fix the configuration file before restarting into another version: {error}")
        })?;
    if changed.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Apply or undo the configuration file's changes ({}) before restarting into another version; the new process starts from the file",
        changed.join(", ")
    ))
}

#[cfg(test)]
#[path = "../../tests/unit/config/status.rs"]
mod tests;
