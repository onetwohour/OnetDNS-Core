use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::error::BoxResult;
use onetdns_core::signal::Signal;
use onetdns_core::{anyhow, MutexExt};

use super::channel::{self, Reply, Start};
use super::command::CHANNEL_ENV;
use super::policy::room_for_successor;
use super::{sys, Joined};
use crate::link::{wire, Link, Links};
use crate::os::usage;
use crate::update::launch::{Requested, Successor};

/// The predecessor introduces itself as soon as it gets the link.
const INTRODUCTION_WAIT: Duration = Duration::from_secs(30);

static LINKS: OnceLock<Arc<Links>> = OnceLock::new();
static HANDING_OVER: AtomicBool = AtomicBool::new(false);

/// On Linux call it before starting threads.
pub fn join(links: &Arc<Links>) -> BoxResult<Joined> {
    if std::env::var_os(CHANNEL_ENV).is_none() {
        return Ok(Joined::default());
    }
    sys::prepare_worker()?;
    let _ = LINKS.set(links.clone());
    let Some(start) = channel::join()? else {
        return Ok(Joined::default());
    };
    let console = match start {
        Start::Fresh => None,
        Start::Successor(stream) => {
            let key =
                wire::introduced(&stream, Instant::now() + INTRODUCTION_WAIT).map_err(|error| {
                    anyhow!(format!(
                        "The running version did not introduce itself: {error}"
                    ))
                })?;
            onetdns_control::adopt_credential_key(&key).map_err(|error| anyhow!(error))?;
            let released = sys::until_released(&stream)?;
            *links.predecessor.lock_recover() = Some(Link::over(stream));
            Some(released)
        }
    };
    Ok(Joined {
        ready: Some(Box::new(|| {
            if let Err(error) = channel::ready() {
                crate::tui::leave();
                onetdns_core::error!(event = "supervisor.ready_signal_failed", %error, "Could not send the service ready signal; aborting startup");
                std::process::exit(1);
            }
            // Privileges can be dropped only while this process has one thread.
            #[cfg(unix)]
            if let Err(error) = channel::watch_supervisor() {
                onetdns_core::error!(event = "supervisor.watch_failed", %error, "Could not watch the supervisor; this process keeps running if the supervisor dies");
            }
        })),
        console,
    })
}

pub fn successor() -> Successor {
    Successor {
        fits: successor_fits,
        request: request_successor,
    }
}

fn successor_fits() -> bool {
    room_for_successor(usage::own_memory()).is_ok()
}

fn request_successor() -> Requested {
    HANDING_OVER.store(true, Ordering::Release);
    let stream = match channel::request_successor() {
        Ok(Reply::Link(stream)) => stream,
        Ok(Reply::Cancelled) => {
            HANDING_OVER.store(false, Ordering::Release);
            return Requested::Cancelled;
        }
        Ok(Reply::Fallback(reason)) | Err(reason) => {
            HANDING_OVER.store(false, Ordering::Release);
            return Requested::Unavailable(reason);
        }
    };
    if let Err(error) = wire::introduce(&stream, &onetdns_control::credential_key()) {
        onetdns_core::warn!(event = "handoff.introduce_failed", %error, "Could not introduce this process to the new version");
    }
    if let Some(links) = LINKS.get() {
        links.offer(Link::over(stream));
    }
    Requested::Linked
}

/// The supervisor's verdict decides, not `handed`.
pub fn settle(handed: bool, stop: &[&Signal]) -> bool {
    let ends = channel::settle(handed, stop);
    if !ends {
        HANDING_OVER.store(false, Ordering::Release);
    }
    ends
}

/// While true, a successor may already have read the configuration.
pub fn handing_over() -> bool {
    HANDING_OVER.load(Ordering::Acquire)
}

#[cfg(test)]
#[path = "../../tests/unit/supervisor/worker.rs"]
mod tests;
