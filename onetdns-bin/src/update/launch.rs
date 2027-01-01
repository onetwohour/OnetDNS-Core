use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use onetdns_core::signal::Signal;

#[cfg(unix)]
use super::install::Install;

/// Asks a supervisor parent to start the install path. Same value as EX_TEMPFAIL.
pub(crate) const UPDATE_EXIT_CODE: i32 = 75;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Launch {
    SupervisedChild,
    SingleProcess,
    /// The operator restarts: a Windows process without a supervisor.
    Manual,
}

impl Launch {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Launch::SupervisedChild => "supervisor",
            Launch::SingleProcess => "exec",
            Launch::Manual => "manual",
        }
    }
}

pub(crate) struct Successor {
    pub(crate) fits: fn() -> bool,
    pub(crate) request: fn() -> Requested,
}

struct Server {
    stop: Arc<Signal>,
    successor: Successor,
}

/// Absent in processes that are not servers, such as management commands.
static SERVER: OnceLock<Server> = OnceLock::new();
static RESTART: AtomicBool = AtomicBool::new(false);

pub(crate) fn register(stop: Arc<Signal>, successor: Successor) {
    let _ = SERVER.set(Server { stop, successor });
}

pub(crate) fn hands_over() -> bool {
    let fits = |server: &Server| (server.successor.fits)();
    current() == Launch::SupervisedChild && SERVER.get().is_some_and(fits)
}

pub(crate) fn current() -> Launch {
    if super::install::supervised_child() {
        Launch::SupervisedChild
    } else if cfg!(unix) {
        Launch::SingleProcess
    } else {
        Launch::Manual
    }
}

/// False when the operator has to restart; the server keeps running then.
pub(crate) fn request_restart() -> bool {
    let Some(server) = SERVER.get() else {
        return false;
    };
    match current() {
        Launch::Manual => false,
        Launch::SupervisedChild => {
            hand_over_or_restart(server);
            true
        }
        Launch::SingleProcess => {
            restart(&server.stop);
            true
        }
    }
}

fn restart(stop: &Signal) {
    RESTART.store(true, Ordering::SeqCst);
    stop.raise();
}

/// On its own thread, so the job that called this ends first and its result goes along.
fn hand_over_or_restart(server: &'static Server) {
    let asked = std::thread::Builder::new()
        .name("update-successor".to_string())
        .spawn(|| match (server.successor.request)() {
            Requested::Linked | Requested::Cancelled => {}
            Requested::Unavailable(reason) => {
                onetdns_core::info!(event = "update.restarting", %reason, "Restarting into the new version, since it cannot take over while this version serves");
                restart(&server.stop);
            }
        });
    if let Err(error) = asked {
        onetdns_core::warn!(event = "update.successor_request_failed", %error, "Could not ask the supervisor to start the new version beside this one; restarting into it");
        restart(&server.stop);
    }
}

pub(crate) fn restart_requested() -> bool {
    RESTART.load(Ordering::SeqCst)
}

#[cfg(unix)]
pub(crate) fn installed_command(install: &Install) -> std::process::Command {
    use std::os::unix::process::CommandExt;

    let mut args = std::env::args_os();
    let argv0 = args
        .next()
        .unwrap_or_else(|| install.path().as_os_str().to_os_string());
    let mut command = std::process::Command::new(install.path());
    command.args(args).arg0(argv0);
    command
}

#[cfg(unix)]
/// The PID stays, so the service manager sees no exit. Returns only when exec fails.
pub(crate) fn exec_installed(install: &Install) -> std::io::Error {
    use std::os::unix::process::CommandExt;

    crate::tui::leave();
    installed_command(install).exec()
}

/// A server that never got ready may never check the stop flag, so this does not wait.
pub(crate) fn start_reverted() -> ! {
    crate::tui::leave();
    #[cfg(unix)]
    match super::install::current() {
        Ok(install) => {
            let error = exec_installed(install);
            onetdns_core::error!(event = "update.revert_exec_failed", path = %install.path().display(), %error, "Could not start the previous version after reverting the update; start OnetDNS again");
        }
        Err(reason) => {
            onetdns_core::error!(event = "update.revert_exec_failed", %reason, "Could not start the previous version after reverting the update; start OnetDNS again");
        }
    }
    #[cfg(not(unix))]
    onetdns_core::error!(
        event = "update.restart_needed",
        "Reverted the update; start OnetDNS again to run the previous version"
    );
    std::process::exit(1)
}

/// Returns only when neither version could start, with the reason.
pub(crate) fn start_installed() -> String {
    crate::tui::leave();
    if super::install::supervised_child() {
        std::process::exit(UPDATE_EXIT_CODE);
    }
    #[cfg(unix)]
    let reason = exec_installed_or_previous();
    #[cfg(not(unix))]
    let reason = "Start OnetDNS again to run the new version".to_string();
    reason
}

#[cfg(unix)]
fn exec_installed_or_previous() -> String {
    let install = match super::install::current() {
        Ok(install) => install,
        Err(reason) => return reason,
    };
    let error = exec_installed(install);
    onetdns_core::error!(event = "update.exec_failed", path = %install.path().display(), %error, "Could not start the new version; putting the previous executable back");
    if let Err(reason) =
        super::apply::undo_unstarted(&format!("Could not start the new version: {error}"))
    {
        return reason;
    }
    format!(
        "Could not start the previous version after putting it back at {}: {}",
        install.path().display(),
        exec_installed(install)
    )
}

pub(crate) enum Requested {
    Linked,
    Cancelled,
    Unavailable(String),
}
