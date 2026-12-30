//! Helpers that the tests of several key groups share.

use crate::keys::Config;

/// Conditions that do not hold are not refused; the operator decides what to enable, and the
/// server only says it will not work.
pub(super) fn saved_with_advisory(toml: &str) -> bool {
    Config::from_toml_str(toml)
        .map(|cfg| !cfg.advisories().is_empty())
        .unwrap_or(false)
}
