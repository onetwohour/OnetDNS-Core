use onetdns_core::PRODUCT_NAME;

pub(crate) mod apply;
pub(crate) mod install;
pub(crate) mod launch;
pub(crate) mod manifest;
pub(crate) mod own_trial;
pub(crate) mod record;
pub(crate) mod release;
pub(crate) mod task;
#[cfg(test)]
#[path = "../../tests/unit/update/testing.rs"]
mod testing;
pub(crate) mod trial;
pub(crate) mod version;

/// Bump it when an older version would misread a release, a record or the start command.
pub(crate) const CONTRACT: u32 = 1;

/// Set only by the release workflow, so an official build never replaces a custom one.
pub(crate) const RELEASE_TARGET: Option<&str> = option_env!("ONETDNS_RELEASE_TARGET");

/// Lowercase only, so each value has one spelling and comparing text compares values.
pub(crate) fn decode_sha256(text: &str) -> Option<[u8; 32]> {
    onetdns_core::from_lower_hex_array(text)
}

/// The update preflight compares a new executable's output with this line.
pub(crate) fn version_line(version: &str) -> String {
    format!("{PRODUCT_NAME} {version}")
}

#[cfg(test)]
#[path = "../../tests/unit/update/mod.rs"]
mod tests;
