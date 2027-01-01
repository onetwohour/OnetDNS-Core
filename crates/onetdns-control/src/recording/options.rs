use std::path::PathBuf;

use crate::anonymize::AnonymizePrefixes;
use crate::querylog::store::Limits;

#[derive(Clone)]
pub struct RecorderOpts {
    pub querylog: bool,

    pub anonymize: Option<AnonymizePrefixes>,

    pub ignored: Vec<String>,

    pub stats_retention_secs: u64,
}

impl Default for RecorderOpts {
    fn default() -> Self {
        Self {
            querylog: true,
            anonymize: None,
            ignored: vec![],
            stats_retention_secs: 0,
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PersistOpts {
    pub stats_file: Option<PathBuf>,

    pub flush_secs: u64,

    pub querylog_store: Option<StoreOpts>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreOpts {
    pub dir: PathBuf,
    pub max_bytes: u64,
    /// 0 keeps them whatever their age.
    pub retention_secs: u64,
    pub optional: bool,
}

impl StoreOpts {
    pub(super) fn limits(&self) -> Limits {
        Limits {
            max_bytes: self.max_bytes,
            retention_us: self.retention_secs.saturating_mul(1_000_000),
        }
    }
}
