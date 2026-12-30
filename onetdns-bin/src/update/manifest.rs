//! Signed release manifest. Only the manifest decides a release's version and each target's
//! executable hash; GitHub API responses and download URLs are not trusted.
//!
//! Nothing is parsed before the signatures check out, so the parser only ever sees bytes signed by
//! trusted keys.

use onetdns_core::ml_dsa::{self, MlDsa87};

use super::{decode_sha256, version::Version, CONTRACT};
use crate::PRODUCT_NAME;

pub(crate) const MANIFEST_FILE: &str = "OnetDNS-release.toml";

/// The release workflow verifies signatures with this file too.
const TRUSTED_KEYS: &str = include_str!("../../release-keys.txt");

/// How a release signs the raw manifest bytes. Each scheme's signature is a release asset of its
/// own, so a version that does not know a scheme never fetches its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    /// The only signature older versions read.
    Ed25519,
    /// Pure ML-DSA-87 with an empty context.
    MlDsa87,
}

impl Scheme {
    pub(crate) const ALL: [Scheme; 2] = [Scheme::Ed25519, Scheme::MlDsa87];

    /// As the key list and messages write it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Scheme::Ed25519 => "Ed25519",
            Scheme::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The release asset holding the signature.
    pub(crate) fn file(self) -> &'static str {
        match self {
            Scheme::Ed25519 => "OnetDNS-release.toml.sig",
            Scheme::MlDsa87 => "OnetDNS-release.toml.ml-dsa-87.sig",
        }
    }

    pub(crate) fn signature_len(self) -> usize {
        match self {
            Scheme::Ed25519 => ed25519_dalek::SIGNATURE_LENGTH,
            Scheme::MlDsa87 => ml_dsa::signature_len::<MlDsa87>(),
        }
    }

    /// The raw public key `hex` spells, if it is one of this scheme.
    fn key(self, hex: &str) -> Option<Box<[u8]>> {
        match self {
            Scheme::Ed25519 => {
                let key = onetdns_core::from_lower_hex_array(hex)?;
                ed25519_dalek::VerifyingKey::from_bytes(&key).ok()?;
                Some(Box::new(key))
            }
            Scheme::MlDsa87 => {
                let key: [u8; ml_dsa::public_key_len::<MlDsa87>()] =
                    onetdns_core::from_lower_hex_array(hex)?;
                Some(Box::new(key))
            }
        }
    }

    /// `verify_strict` also rejects small-order Ed25519 keys and non-canonical signatures.
    fn verifies(self, key: &[u8], bytes: &[u8], signature: &[u8]) -> bool {
        match self {
            Scheme::Ed25519 => {
                let (Ok(key), Ok(signature)) = (
                    <&[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]>::try_from(key),
                    ed25519_dalek::Signature::from_slice(signature),
                ) else {
                    return false;
                };
                ed25519_dalek::VerifyingKey::from_bytes(key)
                    .is_ok_and(|key| key.verify_strict(bytes, &signature).is_ok())
            }
            Scheme::MlDsa87 => ml_dsa::verify::<MlDsa87>(key, bytes, signature).is_ok(),
        }
    }
}

/// A key in release-keys.txt.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedKey {
    scheme: Scheme,
    key: Box<[u8]>,
}

/// The keys in release-keys.txt. Never empty, so a release always needs some signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustedKeys(Vec<TrustedKey>);

impl TrustedKeys {
    /// What a release must be signed with: every scheme among these keys.
    pub(crate) fn schemes(&self) -> impl Iterator<Item = Scheme> + '_ {
        Scheme::ALL
            .into_iter()
            .filter(|scheme| self.0.iter().any(|key| key.scheme == *scheme))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Signature already checked.
pub(crate) struct Manifest {
    /// Checked to equal the chosen tag's version.
    pub(crate) version: String,
    /// No target appears twice.
    pub(crate) assets: Vec<Asset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asset {
    /// The target triple set at build time.
    pub(crate) target: String,
    /// Follows asset_file_name.
    pub(crate) file: String,
    /// Also the download limit.
    pub(crate) size: u64,
    pub(crate) sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManifestError {
    /// The release has no signature of a scheme the trusted keys use.
    Unsigned(Scheme),
    /// No trusted key of the scheme verifies its signature; the contents were not read.
    Signature(Scheme),
    /// The contract number differs from this binary's; this release needs a manual install.
    Contract(i64),
    /// The signatures are good, but the contents break the contract.
    Invalid(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestError::Unsigned(scheme) => write!(
                f,
                "The release manifest has no {} signature, so this installation cannot update itself to it",
                scheme.name()
            ),
            ManifestError::Signature(scheme) => write!(
                f,
                "The {} signature of the release manifest is not from a trusted release key",
                scheme.name()
            ),
            ManifestError::Contract(found) => write!(
                f,
                "The release uses update format {found}, but this version reads format {CONTRACT}; install it manually"
            ),
            ManifestError::Invalid(reason) => write!(f, "The release manifest is invalid: {reason}"),
        }
    }
}

impl Manifest {
    /// None when the release has no executable for this platform.
    pub(crate) fn asset_for(&self, target: &str) -> Option<&Asset> {
        self.assets.iter().find(|asset| asset.target == target)
    }
}

/// Windows needs .exe to run it. This naming is part of the update contract.
pub(crate) fn asset_file_name(version: &str, target: &str) -> String {
    let extension = if target.contains("-windows-") {
        ".exe"
    } else {
        ""
    };
    format!("{PRODUCT_NAME}-{version}-{target}{extension}")
}

/// Any bad line is an error; skipping it would silently drop a key the owner added.
pub(crate) fn trusted_keys() -> Result<TrustedKeys, String> {
    parse_keys(TRUSTED_KEYS)
}

/// One key per line: the scheme name, a space, and the raw public key in lowercase hex.
pub(super) fn parse_keys(text: &str) -> Result<TrustedKeys, String> {
    let mut keys = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let (name, hex) = line.split_once(' ').ok_or_else(|| {
            format!("Line {number} of the release key list is not a signature scheme and a key")
        })?;
        let scheme = Scheme::ALL
            .into_iter()
            .find(|scheme| scheme.name() == name)
            .ok_or_else(|| {
                format!("Line {number} of the release key list names an unknown signature scheme {name}")
            })?;
        let key = scheme.key(hex).ok_or_else(|| {
            format!("Line {number} of the release key list is not a valid {name} public key in lowercase hexadecimal")
        })?;
        keys.push(TrustedKey { scheme, key });
    }
    if keys.is_empty() {
        return Err(
            "This executable has no release signing key, so it cannot verify releases".to_string(),
        );
    }
    Ok(TrustedKeys(keys))
}

/// `signatures` holds the signature assets the release has. The manifest version must equal
/// `tag_version`, the chosen release tag's.
pub(crate) fn open(
    bytes: &[u8],
    signatures: &[(Scheme, Vec<u8>)],
    keys: &TrustedKeys,
    tag_version: &str,
) -> Result<Manifest, ManifestError> {
    verify(bytes, signatures, keys)?;
    let manifest = parse(bytes)?;
    if manifest.version != tag_version {
        return Err(ManifestError::Invalid(format!(
            "it describes version {}, but the release tag is version {tag_version}",
            manifest.version
        )));
    }
    Ok(manifest)
}

/// Every scheme among the keys must verify, so forging a release takes breaking all of them.
fn verify(
    bytes: &[u8],
    signatures: &[(Scheme, Vec<u8>)],
    keys: &TrustedKeys,
) -> Result<(), ManifestError> {
    for scheme in keys.schemes() {
        let signature = signatures
            .iter()
            .find_map(|(signed, signature)| (*signed == scheme).then_some(signature.as_slice()))
            .ok_or(ManifestError::Unsigned(scheme))?;
        if !keys
            .0
            .iter()
            .any(|key| key.scheme == scheme && scheme.verifies(&key.key, bytes, signature))
        {
            return Err(ManifestError::Signature(scheme));
        }
    }
    Ok(())
}

/// Keys this version does not know are skipped, so a release adds keys older versions may ignore
/// without a new contract number.
fn parse(bytes: &[u8]) -> Result<Manifest, ManifestError> {
    use onetdns_config::toml::Value;

    let invalid = |reason: &str| ManifestError::Invalid(reason.to_string());
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("it is not UTF-8"))?;
    let root = onetdns_config::toml::parse(text).map_err(ManifestError::Invalid)?;
    let table = root
        .as_table()
        .ok_or_else(|| invalid("it is not a table"))?;

    let format = table
        .get("format")
        .and_then(Value::as_int)
        .ok_or_else(|| invalid("format is missing"))?;
    if format != i64::from(CONTRACT) {
        return Err(ManifestError::Contract(format));
    }
    if table.get("product").and_then(Value::as_str) != Some(PRODUCT_NAME) {
        return Err(invalid("it is not an OnetDNS release"));
    }
    let version = table
        .get("version")
        .and_then(Value::as_str)
        .filter(|version| Version::parse(version).is_some())
        .ok_or_else(|| invalid("version is missing or is not a release version"))?
        .to_string();

    let entries = table
        .get("asset")
        .and_then(Value::as_array)
        .filter(|entries| !entries.is_empty())
        .ok_or_else(|| invalid("it lists no executables"))?;
    let mut assets: Vec<Asset> = Vec::with_capacity(entries.len());
    for entry in entries {
        let asset = parse_asset(entry, &version)?;
        if assets.iter().any(|seen| seen.target == asset.target) {
            return Err(ManifestError::Invalid(format!(
                "target {} is listed twice",
                asset.target
            )));
        }
        assets.push(asset);
    }
    Ok(Manifest { version, assets })
}

fn parse_asset(entry: &onetdns_config::toml::Value, version: &str) -> Result<Asset, ManifestError> {
    use onetdns_config::toml::Value;

    let invalid = |reason: &str| ManifestError::Invalid(reason.to_string());
    let table = entry
        .as_table()
        .ok_or_else(|| invalid("an asset entry is not a table"))?;
    let target = table
        .get("target")
        .and_then(Value::as_str)
        .filter(|target| {
            !target.is_empty()
                && target
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
        .ok_or_else(|| invalid("an asset has no valid target"))?
        .to_string();
    let file = table
        .get("file")
        .and_then(Value::as_str)
        .filter(|file| *file == asset_file_name(version, &target))
        .ok_or_else(|| {
            ManifestError::Invalid(format!(
                "the file name of target {target} does not follow the release naming rule"
            ))
        })?
        .to_string();
    let size = table
        .get("size")
        .and_then(Value::as_int)
        .and_then(|size| u64::try_from(size).ok())
        .filter(|size| *size > 0)
        .ok_or_else(|| ManifestError::Invalid(format!("target {target} has no valid size")))?;
    let sha256 = table
        .get("sha256")
        .and_then(Value::as_str)
        .and_then(decode_sha256)
        .ok_or_else(|| ManifestError::Invalid(format!("target {target} has no valid sha256")))?;
    Ok(Asset {
        target,
        file,
        size,
        sha256,
    })
}

#[cfg(test)]
#[path = "../../tests/unit/update/manifest.rs"]
mod tests;
