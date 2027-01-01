//! If this breaks, the contract changed: bump CONTRACT unless older versions may skip it.

use super::*;

use ed25519_dalek::{Signer, SigningKey};

use super::manifest::{self, Scheme};
use super::record::{Record, State};
use crate::cli::{parse_argv, Command, ServiceAction};
use crate::update::version_line;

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
/// The ML-DSA-87 key and signature come from OpenSSL; see testdata/README.md.
fn manifest_fixture_opens() {
    let key = SigningKey::from_bytes(&[42; 32]);
    let (ml_dsa_key, ml_dsa_signature) =
        include_str!("../../../../testdata/mldsa87_release_manifest.hex")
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
fn record_fixture_round_trips() {
    let record = Record::parse(RECORD).expect("계약 1 의 기록");
    assert_eq!(record.state, State::Reverted);
    assert_eq!(record.from, "0.1.0-alpha.5");
    assert_eq!(record.to, "0.1.0-alpha.6");
    assert_eq!(record.encode(), RECORD);
}

#[test]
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
fn version_line_is_product_and_version() {
    assert_eq!(version_line("0.1.0-alpha.6"), "OnetDNS 0.1.0-alpha.6");
}

#[test]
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
fn release_workflow_writes_this_contract_number() {
    let declared: Vec<&str> = include_str!("../../../../.github/workflows/release.yml")
        .lines()
        .filter_map(|line| line.trim().strip_prefix("UPDATE_CONTRACT:"))
        .map(str::trim)
        .collect();
    assert_eq!(declared, [CONTRACT.to_string()]);
}

#[test]
fn release_workflow_signs_with_every_scheme() {
    let workflow = include_str!("../../../../.github/workflows/release.yml");
    for scheme in Scheme::ALL {
        assert!(workflow.contains(scheme.name()), "{}", scheme.name());
        assert!(workflow.contains(scheme.file()), "{}", scheme.file());
    }
}
