use std::sync::Arc;

use crate::Config;

pub type RestartHook = Arc<dyn Fn(&Config) -> Result<(), String> + Send + Sync>;

/// Cannot fail.
pub type Start = Box<dyn FnOnce() + Send>;

/// The running task goes on until the returned start is called.
pub type StagedRestart = Arc<dyn Fn(&Config) -> Result<Start, String> + Send + Sync>;
