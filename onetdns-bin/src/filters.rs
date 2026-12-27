//! Downloads blocklists and RPZ feeds and compiles them with the config into the filter engine.

mod build;
pub(crate) mod builds;
mod compiled_cache;
mod config_rules;
/// Blocking engine state for one generation, and the job that keeps its lists current.
pub(crate) mod runtime;
pub(crate) mod service_catalog;
pub(crate) mod sources;
mod worker;

pub(crate) use build::{build_filter, validate_filter_config, BuiltFilter};
pub(crate) use config_rules::same_rewrite;
