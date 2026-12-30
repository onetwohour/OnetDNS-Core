//! Finds new versions among GitHub releases and downloads executables. Only tag names are read from
//! the listing; download URLs are built under the fixed repository, and versions and hashes come
//! only from the signed manifest.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use onetdns_config::UpdateChannel;
use onetdns_core::fs::unnamed_copy;
use onetdns_http::{HostResolver, HttpError, Resp};

use super::manifest::{self, Asset, ManifestError, Scheme, TrustedKeys};
use super::version::Version;

/// The first page holds the 30 most recent releases.
const RELEASES_API: &str = "https://api.github.com/repos/onetwohour/OnetDNS-Core/releases";
const DOWNLOAD_BASE: &str = "https://github.com/onetwohour/OnetDNS-Core/releases/download";
const RELEASE_PAGE_BASE: &str = "https://github.com/onetwohour/OnetDNS-Core/releases/tag";
const SMALL_TIMEOUT: Duration = Duration::from_secs(30);
const EXECUTABLE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
/// A verified release and the executable this binary takes from it.
pub(crate) struct Release {
    pub(crate) version: String,
    /// The one matching this binary's asset key.
    pub(crate) asset: Asset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Finding {
    UpToDate,
    Available(Release),
    /// Self-update cannot install the highest candidate; lower candidates are not tried.
    Manual {
        version: String,
        reason: String,
    },
}

pub(crate) fn release_page(version: &str) -> String {
    format!("{RELEASE_PAGE_BASE}/v{version}")
}

/// A bad manifest signature or a failed fetch is an error; a release that needs a manual install is
/// a result.
pub(crate) fn check(
    current: &Version,
    channel: UpdateChannel,
    target: &str,
    keys: &TrustedKeys,
    resolver: &HostResolver,
) -> Result<Finding, String> {
    let listing = fetch(RELEASES_API, SMALL_TIMEOUT, resolver)?
        .ok_or_else(|| "GitHub did not find the OnetDNS release list".to_string())?;
    let newest = newest_candidate(listing, current, channel)
        .map_err(|error| format!("Could not read the GitHub release list: {error}"))?;
    let Some(candidate) = newest else {
        return Ok(Finding::UpToDate);
    };
    let version = candidate.to_string();
    let url = asset_url(&version, manifest::MANIFEST_FILE);
    let manifest = match fetch(&url, SMALL_TIMEOUT, resolver)? {
        Some(response) => Some(response.into_bytes().map_err(|error| failed(&url, error))?),
        None => None,
    };
    let mut signatures = Vec::new();
    if manifest.is_some() {
        for scheme in keys.schemes() {
            let url = asset_url(&version, scheme.file());
            if let Some(response) = fetch(&url, SMALL_TIMEOUT, resolver)? {
                // One byte over the length is enough to refuse a longer one.
                let mut body = response.body.take(scheme.signature_len() as u64 + 1);
                let mut signature = Vec::new();
                body.read_to_end(&mut signature)
                    .map_err(|error| failed(&url, error))?;
                signatures.push((scheme, signature));
            }
        }
    }
    open_release(manifest.as_deref(), &signatures, &version, target, keys)
}

/// Downloads the executable to a file in `folder`. What it holds is checked when it is staged.
pub(crate) fn download(
    release: &Release,
    folder: &Path,
    resolver: &HostResolver,
) -> Result<File, String> {
    let url = asset_url(&release.version, &release.asset.file);
    let response = fetch(&url, EXECUTABLE_TIMEOUT, resolver)?.ok_or_else(|| {
        format!(
            "The update manifest of version {} lists {}, but the release does not have that file",
            release.version, release.asset.file
        )
    })?;
    unnamed_copy(folder, response.body.take(release.asset.size))
        .map_err(|error| failed(&url, error))
}

/// The version is signature-checked or parsed from a tag, so it goes into the path as is.
fn asset_url(version: &str, file: &str) -> String {
    format!("{DOWNLOAD_BASE}/v{version}/{file}")
}

/// None for a 404. Names resolve only through `resolver`, and internal addresses are never
/// connected to, redirects included.
fn fetch(url: &str, timeout: Duration, resolver: &HostResolver) -> Result<Option<Resp>, String> {
    let response = onetdns_http::get(url, Some(timeout))
        .resolver(resolver.clone())
        .deny_private_targets()
        .call()
        .map_err(|error| failed(url, error))?;
    match response.status {
        200 => Ok(Some(response)),
        404 => Ok(None),
        status => Err(format!("{url} answered with HTTP status {status}")),
    }
}

fn failed(url: &str, error: impl std::fmt::Display) -> String {
    format!("Could not download {url}: {error}")
}

/// Only tag names are read; tags that do not start with v or do not parse as versions are skipped.
fn newest_candidate(
    listing: Resp,
    current: &Version,
    channel: UpdateChannel,
) -> Result<Option<Version>, HttpError> {
    let mut newest = None;
    listing.for_each_json(|release| {
        let tag = release.get("tag_name").and_then(|tag| tag.as_str());
        let version = tag.and_then(Version::from_tag);
        let candidate = version.filter(|version| current.accepts(version, channel));
        newest = candidate.max(newest.take());
    })?;
    Ok(newest)
}

/// `manifest` is None when the release lacks it, and `signatures` holds the signatures it has. A
/// bad signature is an error rather than a manual-install notice: it may be a key change, but it
/// may also be a replaced asset.
fn open_release(
    manifest: Option<&[u8]>,
    signatures: &[(Scheme, Vec<u8>)],
    version: &str,
    target: &str,
    keys: &TrustedKeys,
) -> Result<Finding, String> {
    let manual = |reason: String| {
        Ok(Finding::Manual {
            version: version.to_string(),
            reason,
        })
    };
    let Some(manifest) = manifest else {
        return manual(format!(
            "Version {version} has no update manifest, so this installation cannot update itself to it"
        ));
    };
    let opened = match manifest::open(manifest, signatures, keys, version) {
        Ok(opened) => opened,
        Err(ManifestError::Signature(scheme)) => {
            return Err(format!(
                "The {} signature of the version {version} update manifest is not from a trusted release key, so it was not used",
                scheme.name()
            ))
        }
        Err(error) => return manual(error.to_string()),
    };
    match opened.asset_for(target) {
        Some(asset) => Ok(Finding::Available(Release {
            version: opened.version.clone(),
            asset: asset.clone(),
        })),
        None => manual(format!(
            "Version {version} has no executable for this platform ({target})"
        )),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/update/release.rs"]
mod tests;
