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

/// One reader at a time, as nothing bounds the config each builds from the text.
pub(crate) struct SavedText {
    text: SecretString,
    _turn: MutexGuard<'static, ()>,
}

impl SavedText {
    fn turn() -> MutexGuard<'static, ()> {
        static TURN: Mutex<()> = Mutex::new(());
        TURN.lock_recover()
    }

    pub(crate) fn read(path: &std::path::Path) -> Result<Self, String> {
        let turn = Self::turn();
        let text = Config::read_text(path).map_err(|error| error.to_string())?;
        Ok(Self {
            text: SecretString::from(text),
            _turn: turn,
        })
    }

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

pub(crate) fn saved_config_etag(path: Option<&std::path::Path>) -> Option<String> {
    let text = SavedText::read(path?).ok()?;
    Some(onetdns_control::config_etag(&text))
}

fn config_changed_keys_for_status(
    runtime: &Config,
    desired: &Config,
) -> (Vec<String>, Vec<String>) {
    let desired = normalize_config_for_comparison(runtime, desired);
    let changed = config_changed_keys(runtime, &desired);
    let restart = service_restart_keys(runtime, &desired, &changed);
    (changed, restart)
}

type Pending = Result<(Vec<String>, Vec<String>), String>;

fn pending(text: &str, runtime: &Config) -> Pending {
    let desired = Config::from_toml_str(text).map_err(|error| error.to_string())?;
    Ok(config_changed_keys_for_status(runtime, &desired))
}

#[derive(Default)]
pub(crate) struct StatusMemo(Mutex<Option<Judged>>);

struct Judged {
    /// A weak reference keeps the address taken, so no new config can pass for this one.
    runtime: Weak<Config>,
    etag: String,
    pending: Pending,
}

impl StatusMemo {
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

/// `failed` is locked only to compare texts, as a generation becoming ready waits for it.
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

/// Restarting into another version on a file that never ran would blame that version.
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
