use std::ffi::OsString;
use std::path::Path;

/// A descriptor on Unix, a handle on Windows.
pub(super) const CHANNEL_ENV: &str = "ONETDNS_SUPERVISOR_CHANNEL";

pub(super) struct WorkerCommand<'a> {
    pub(super) image: &'a Path,
    /// The name ps and service managers show.
    pub(super) program: &'a Path,
    pub(super) args: Vec<OsString>,
    pub(super) env: Vec<(&'static str, OsString)>,
}
