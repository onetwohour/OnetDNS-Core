#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use crate::update::launch::{Requested, Successor};

#[derive(Default)]
pub struct Joined {
    pub ready: Option<Box<dyn FnOnce() + Send>>,
    pub console: Option<crate::tui::Wait>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod channel;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod command;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod policy;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod supervise;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod worker;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix as sys;
#[cfg(windows)]
use windows as sys;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use supervise::run;
#[cfg(windows)]
pub use supervise::{run_service, Ended};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use worker::{handing_over, join, settle, successor};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn join(_links: &std::sync::Arc<crate::link::Links>) -> onetdns_core::error::BoxResult<Joined> {
    Ok(Joined::default())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn settle(handed: bool, _stop: &[&onetdns_core::signal::Signal]) -> bool {
    handed
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn handing_over() -> bool {
    false
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn successor() -> Successor {
    Successor {
        fits: || false,
        request: || Requested::Unavailable("this system runs no supervisor".to_string()),
    }
}
