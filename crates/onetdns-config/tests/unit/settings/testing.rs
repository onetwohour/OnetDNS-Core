use crate::keys::Config;

pub(super) fn saved_with_advisory(toml: &str) -> bool {
    Config::from_toml_str(toml)
        .map(|cfg| !cfg.advisories().is_empty())
        .unwrap_or(false)
}
