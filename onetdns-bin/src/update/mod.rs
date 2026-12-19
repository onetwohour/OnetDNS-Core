//! Self-update: checks for releases, verifies the binary against a signed manifest, swaps it at the
//! install path, and trial-runs the new version to confirm or roll back.
//! docs/architecture/self-update.md owns the design.

pub(crate) mod apply;
pub(crate) mod install;
pub(crate) mod launch;
pub(crate) mod manifest;
pub(crate) mod record;
pub(crate) mod release;
#[cfg(test)]
mod scratch;
pub(crate) mod task;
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
/// Pins the update contract. An older version downloads, checks, and launches the newer one, and
/// each reads the records the other writes, so these shapes bind two versions.
///
/// If this breaks, the contract changed. Adding a key older versions may skip only updates the
/// fixtures; any other change bumps CONTRACT with them, or older versions misread the new format.
mod tests {
    use super::manifest::{self, Scheme};
    use super::record::{Record, State};
    use super::*;
    use crate::cli::{parse_argv, version_line, Command, ServiceAction};
    use ed25519_dalek::{Signer, SigningKey};

    const MANIFEST: &str = "format = 1
product = \"OnetDNS\"
version = \"0.1.0-alpha.6\"

[[asset]]
target = \"x86_64-unknown-linux-musl\"
file = \"OnetDNS-0.1.0-alpha.6-x86_64-unknown-linux-musl\"
size = 11836928
sha256 = \"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\"

[[asset]]
target = \"x86_64-pc-windows-msvc\"
file = \"OnetDNS-0.1.0-alpha.6-x86_64-pc-windows-msvc.exe\"
size = 9437184
sha256 = \"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"
";

    const RECORD: &str = "format=1
state=reverted
from=0.1.0-alpha.5
to=0.1.0-alpha.6
from_sha256=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
to_sha256=0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
reason=The new version did not become ready before the trial deadline
";

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_string()).collect()
    }

    #[test]
    /// Signatures over the raw bytes. The ML-DSA-87 key and signature come from OpenSSL, as the
    /// release workflow makes them; testdata/README.md says how.
    fn manifest_fixture_opens() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let (ml_dsa_key, ml_dsa_signature) =
            include_str!("../../../testdata/mldsa87_release_manifest.hex")
                .split_once('\n')
                .expect("키 줄과 서명 줄");
        let keys = manifest::parse_keys(&format!(
            "Ed25519 {}\n{ml_dsa_key}\n",
            onetdns_core::to_hex(key.verifying_key().as_bytes())
        ))
        .expect("키 목록");
        let signatures = [
            (
                Scheme::Ed25519,
                key.sign(MANIFEST.as_bytes()).to_bytes().to_vec(),
            ),
            (
                Scheme::MlDsa87,
                onetdns_core::from_hex(ml_dsa_signature.trim_end()).expect("16진수 서명"),
            ),
        ];
        for (scheme, signature) in &signatures {
            assert_eq!(signature.len(), scheme.signature_len(), "{}", scheme.name());
        }
        let opened = manifest::open(MANIFEST.as_bytes(), &signatures, &keys, "0.1.0-alpha.6")
            .expect("계약 1 의 매니페스트");
        assert_eq!(opened.assets.len(), 2);
        assert_eq!(
            onetdns_core::to_hex(
                &opened
                    .asset_for("x86_64-unknown-linux-musl")
                    .expect("Linux 자산")
                    .sha256
            ),
            "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
        );
        assert_eq!(manifest::MANIFEST_FILE, "OnetDNS-release.toml");
        assert_eq!(Scheme::Ed25519.file(), "OnetDNS-release.toml.sig");
        assert_eq!(Scheme::MlDsa87.file(), "OnetDNS-release.toml.ml-dsa-87.sig");
        assert_eq!(
            manifest::asset_file_name("1.2.3", "aarch64-unknown-linux-musl"),
            "OnetDNS-1.2.3-aarch64-unknown-linux-musl"
        );
        assert_eq!(
            manifest::asset_file_name("1.2.3", "x86_64-pc-windows-msvc"),
            "OnetDNS-1.2.3-x86_64-pc-windows-msvc.exe"
        );
    }

    #[test]
    /// Writing back what was read must be byte-identical.
    fn record_fixture_round_trips() {
        let record = Record::parse(RECORD).expect("계약 1 의 기록");
        assert_eq!(record.state, State::Reverted);
        assert_eq!(record.from, "0.1.0-alpha.5");
        assert_eq!(record.to, "0.1.0-alpha.6");
        assert_eq!(record.encode(), RECORD);
    }

    #[test]
    /// What a later version adds, at the top of the manifest, in an asset, and in a record.
    fn keys_a_later_version_adds_are_skipped() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let keys = manifest::parse_keys(&format!(
            "Ed25519 {}\n",
            onetdns_core::to_hex(key.verifying_key().as_bytes())
        ))
        .expect("키 목록");
        let open = |text: &str| {
            let signature = key.sign(text.as_bytes()).to_bytes().to_vec();
            manifest::open(
                text.as_bytes(),
                &[(Scheme::Ed25519, signature)],
                &keys,
                "0.1.0-alpha.6",
            )
        };
        let later = MANIFEST
            .replacen("\n\n", "\nnotes = \"later\"\n\n", 1)
            .replace("sha256 = ", "compression = \"none\"\nsha256 = ");
        assert_ne!(later, MANIFEST);
        assert_eq!(open(&later), open(MANIFEST));
        assert!(open(MANIFEST).is_ok());

        assert_eq!(
            Record::parse(&format!("{RECORD}started=1700000000\n")),
            Record::parse(RECORD)
        );
    }

    #[test]
    /// The --version output the preflight compares.
    fn version_line_is_product_and_version() {
        assert_eq!(version_line("0.1.0-alpha.6"), "OnetDNS 0.1.0-alpha.6");
    }

    #[test]
    /// An older supervisor launches the new binary with its own arguments, and the service
    /// registration uses the older version's command line; if the new version cannot parse them, it
    /// exits before reading the record and the trial never runs. The preflight's config check
    /// command is included.
    fn server_start_command_lines_parse() {
        let Ok(Command::Run {
            config,
            no_web,
            no_supervisor,
        }) = parse_argv(&argv(&[
            "run",
            "--config",
            "/etc/onetdns.toml",
            "--no-web",
            "--no-supervisor",
        ]))
        else {
            panic!("감독자가 자식을 띄우는 명령줄");
        };
        assert_eq!(
            config.as_deref(),
            Some(std::path::Path::new("/etc/onetdns.toml"))
        );
        assert!(no_web && no_supervisor);

        assert!(matches!(
            parse_argv(&argv(&["run", "--config", "/etc/onetdns.toml"])),
            Ok(Command::Run {
                no_web: false,
                no_supervisor: false,
                ..
            })
        ));
        assert!(matches!(
            parse_argv(&argv(&["--config", "/etc/onetdns.toml"])),
            Ok(Command::Run { .. })
        ));
        assert!(matches!(parse_argv(&[]), Ok(Command::Run { .. })));

        let service = parse_argv(&argv(&[
            "service",
            "run",
            "--config",
            "C:\\OnetDNS\\OnetDNS.toml",
        ]));
        #[cfg(windows)]
        assert!(matches!(
            service,
            Ok(Command::Service {
                action: ServiceAction::Run { config: Some(_) }
            })
        ));
        #[cfg(not(windows))]
        assert!(matches!(
            service,
            Ok(Command::Service {
                action: ServiceAction::Run {}
            })
        ));

        assert!(matches!(
            parse_argv(&argv(&["--cli", "check", "--config", "/etc/onetdns.toml"])),
            Ok(Command::Check { config: Some(_) })
        ));
    }

    #[test]
    /// The workflow writes UPDATE_CONTRACT as format. Bumping only CONTRACT would ship a changed
    /// format under the old number, and older versions would fail installing it automatically.
    fn release_workflow_writes_this_contract_number() {
        let declared: Vec<&str> = include_str!("../../../.github/workflows/release.yml")
            .lines()
            .filter_map(|line| line.trim().strip_prefix("UPDATE_CONTRACT:"))
            .map(str::trim)
            .collect();
        assert_eq!(declared, [CONTRACT.to_string()]);
    }

    #[test]
    /// The workflow reads the key list and writes each signature asset under the same names.
    fn release_workflow_signs_with_every_scheme() {
        let workflow = include_str!("../../../.github/workflows/release.yml");
        for scheme in Scheme::ALL {
            assert!(workflow.contains(scheme.name()), "{}", scheme.name());
            assert!(workflow.contains(scheme.file()), "{}", scheme.file());
        }
    }
}
