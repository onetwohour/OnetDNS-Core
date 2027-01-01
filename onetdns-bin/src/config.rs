pub(crate) mod auto;
pub(crate) mod edit;

use std::io::Write as _;
use std::sync::{Arc, Mutex};

use onetdns_config::write_lock::config_write_lock;
use onetdns_config::Config;
use onetdns_core::fs::Staged;
use onetdns_core::signal::Signal;

pub(crate) fn apply_config_edit(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    reload: &Signal,
    edit: impl FnOnce(&str) -> Result<String, String>,
) -> Result<(), String> {
    let _write_guard = config_write_lock().lock();
    apply_config_edit_locked(path, prev, reload, edit)
}

pub(crate) fn apply_config_edit_locked(
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    reload: &Signal,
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
    write_config_text(p, &new_text)?;
    *prev.lock_recover() = Some(current);
    reload.raise();
    Ok(())
}

/// On failure restores the file, so no restart applies what was reported as failed.
pub(crate) fn write_config_text(p: &std::path::Path, new_text: &str) -> Result<(), String> {
    use onetdns_core::fs::{change_together, failed_at};
    change_together(
        &[p],
        |p| {
            Staged::write(p, false, |file| file.write_all(new_text.as_bytes()))
                .map_err(|error| failed_at(p, &error))
        },
        |_| Ok(()),
        |p, ()| Config::read_text(p).is_ok_and(|held| held == new_text),
    )
    .map(drop)
    .map_err(|error| error.to_string())
}

pub(crate) type ConfigTextSlot = Arc<Mutex<Option<onetdns_core::SecretString>>>;

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;
