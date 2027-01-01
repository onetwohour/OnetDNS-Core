use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use onetdns_config::Config;
use onetdns_core::error::BoxResult;
use onetdns_core::fs::atomic_write_private;
use onetdns_core::{anyhow, PRODUCT_NAME};

use super::edit::{rewrite_config_kv, toml_quote};
use crate::{CONFIG_FILE_NAME, DEFAULT_CONTROL_LISTEN};

static NO_WEB: AtomicBool = AtomicBool::new(false);

/// Set once, before the first config is read.
pub(crate) fn start_without_web(no_web: bool) {
    NO_WEB.store(no_web, Ordering::Relaxed);
}

pub(crate) fn default_control_listen() -> Option<SocketAddr> {
    (!NO_WEB.load(Ordering::Relaxed)).then_some(DEFAULT_CONTROL_LISTEN)
}

pub(crate) fn apply_web_defaults(
    cfg: &mut Config,
    config_path: Option<&std::path::Path>,
) -> Vec<String> {
    if cfg.control_listen.is_some() {
        return Vec::new();
    }
    let Some(addr) = default_control_listen() else {
        onetdns_core::info!(
            event = "serve.dashboard_disabled",
            "Starting DNS without the dashboard"
        );
        return Vec::new();
    };
    cfg.control_listen = Some(addr);
    let auto_token = cfg.control_token.is_empty();
    let mut persisted = false;
    if auto_token {
        cfg.control_token = gen_token().into();
        if let Some(path) = config_path {
            match persist_control_token(path, &cfg.control_token) {
                Ok(()) => persisted = true,
                Err(error) => onetdns_core::error!(event = "control.token_save_failed",
                    path = %path.display(), %error,
                    "Could not save the management token to the configuration file; using a temporary token for this run only"
                ),
            }
        }
    }
    // Whoever wrote the token into the config already knows it.
    let mut banner = vec![format!("Dashboard: http://{addr}/")];
    if auto_token {
        banner.push(format!("Token: {}", cfg.control_token.as_str()));
        banner.push(if persisted {
            "The token is saved in the configuration file, so it stays the same next time."
                .to_string()
        } else {
            "This token is for this run only. To keep it, set control_token in the configuration file.".to_string()
        });
        banner.push("Pass --no-web to run DNS without the dashboard.".to_string());
    }
    banner
}

fn persist_control_token(path: &std::path::Path, token: &str) -> Result<(), String> {
    let text =
        onetdns_core::SecretString::from(Config::read_text(path).map_err(|e| e.to_string())?);
    let new_text = onetdns_core::SecretString::from(rewrite_config_kv(
        &text,
        "control_token",
        &toml_quote(token),
    )?);
    atomic_write_private(path, new_text.as_bytes()).map_err(|e| e.to_string())
}

fn auto_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    base.map(|b| b.join(PRODUCT_NAME).join(CONFIG_FILE_NAME))
}

pub(crate) fn existing_auto_config() -> Option<PathBuf> {
    auto_config_path().filter(|path| path.is_file())
}

#[cfg(windows)]
const CONFIG_ACCESS_HINT: &str = "If OnetDNS last ran as administrator, run it as administrator once to restore access for this account";
#[cfg(not(windows))]
const CONFIG_ACCESS_HINT: &str = "Check the owner and permissions of the file";

pub(crate) fn start_config(given: Option<PathBuf>, no_web: bool) -> BoxResult<Option<PathBuf>> {
    if given.is_some() {
        return Ok(given);
    }
    let Some(path) = auto_config_path() else {
        return Ok(None);
    };
    let result = open_auto_config(path, !no_web);
    #[cfg(windows)]
    if let Err(error) = &result {
        hold_console_window(&error.to_string());
    }
    result
}

fn open_auto_config(path: PathBuf, create: bool) -> BoxResult<Option<PathBuf>> {
    let exists = path
        .try_exists()
        .map_err(|error| unusable_config(&path, &error))?;
    if !exists && !create {
        return Ok(None);
    }
    let prepared = prepare_auto_config(&path, exists);
    settle_auto_config(path, exists, prepared)
}

/// Defaults would hide its settings and accounts behind a first-time setup.
fn settle_auto_config(
    path: PathBuf,
    exists: bool,
    prepared: std::io::Result<()>,
) -> BoxResult<Option<PathBuf>> {
    match prepared {
        Ok(()) => Ok(Some(path)),
        Err(error) if exists => Err(unusable_config(&path, &error)),
        Err(error) => {
            onetdns_core::error!(event = "config.autocreate_failed", path = %path.display(), %error, "Could not create the configuration file; running on defaults without saving changes");
            Ok(None)
        }
    }
}

fn unusable_config(
    path: &std::path::Path,
    error: &std::io::Error,
) -> Box<dyn std::error::Error + Send + Sync> {
    anyhow!(
        "OnetDNS did not start because it could not use {}: {error}. {CONFIG_ACCESS_HINT}",
        path.display()
    )
}

fn prepare_auto_config(path: &std::path::Path, exists: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    if exists {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
    } else {
        let body = format!(
            "# Configuration file created automatically by OnetDNS. Edit it in the dashboard or a text editor.\n# Each setting is described in the documentation and on the dashboard's full settings page.\ncontrol_token = \"{}\"\n",
            gen_token()
        );
        atomic_write_private(path, body.as_bytes())?;
        onetdns_core::info!(event = "config.autocreated", path = %path.display(), "Created a default configuration file");
    }
    #[cfg(windows)]
    onetdns_core::fs::restrict_to_owner(path)?;
    Ok(())
}

/// A double-clicked program's window closes on exit, taking the reason with it.
#[cfg(windows)]
fn hold_console_window(message: &str) {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(processes: *mut u32, count: u32) -> u32;
    }
    let mut processes = [0u32; 2];
    // SAFETY: the buffer holds the two entries it is declared to.
    if unsafe { GetConsoleProcessList(processes.as_mut_ptr(), 2) } == 1 {
        eprintln!("{message}\n\nThis window closes in 60 seconds.");
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

pub(crate) fn gen_token() -> String {
    onetdns_core::to_hex(&onetdns_core::random_array::<32>())
}

#[cfg(test)]
#[path = "../../tests/unit/config/auto.rs"]
mod tests;
