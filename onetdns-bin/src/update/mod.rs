//! Self-update: checks for releases, verifies the binary against a signed manifest, swaps it at the
//! install path, and trial-runs the new version to confirm or roll back.
//! docs/architecture/self-update.md owns the design.

pub(crate) mod apply;
pub(crate) mod install;
pub(crate) mod launch;
pub(crate) mod manifest;
pub(crate) mod record;
pub(crate) mod release;
pub(crate) mod task;
#[cfg(test)]
#[path = "../../tests/unit/update/testing.rs"]
mod testing;
pub(crate) mod trial;
pub(crate) mod version;

/// The format of manifests and update records.
///
/// Bump it when an older version would misread a release or a record: a manifest or record key it
/// must not skip, a key whose meaning changes, a published signature scheme or its asset, asset
/// naming, replacement file names, the --version output and check exit codes, or the server start
/// command line. Older versions do not install a release with another number automatically, so
/// that release takes one manual step. Keys older versions may skip need no bump, since they skip
/// keys they do not know, and neither does a new signature scheme in an asset of its own: older
/// versions never fetch it.
pub(crate) const CONTRACT: u32 = 1;

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Asset key, set only by the release workflow. Without it the binary takes no part in updates, so
/// a custom build with chosen features is never replaced by an official one.
pub(crate) const RELEASE_TARGET: Option<&str> = option_env!("ONETDNS_RELEASE_TARGET");

/// Lowercase only, so each value has one spelling and comparing record and manifest text compares
/// values.
pub(crate) fn decode_sha256(text: &str) -> Option<[u8; 32]> {
    onetdns_core::from_lower_hex_array(text)
}

#[cfg(test)]
#[path = "../../tests/unit/update/mod.rs"]
mod tests;
