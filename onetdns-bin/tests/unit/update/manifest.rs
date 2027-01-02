use super::*;
use ed25519_dalek::{Signer, SigningKey};

type MlDsa87Key = ml_dsa::SigningKey<MlDsa87>;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn ml_dsa_key(seed: u8) -> MlDsa87Key {
    MlDsa87Key::from_seed(&[seed; 32])
}

fn ed25519_line(key: &SigningKey) -> String {
    format!(
        "Ed25519 {}\n",
        onetdns_core::to_hex(key.verifying_key().as_bytes())
    )
}

fn ml_dsa_line(key: &MlDsa87Key) -> String {
    format!("ML-DSA-87 {}\n", onetdns_core::to_hex(key.public_key()))
}

fn ed25519_signature(key: &SigningKey, bytes: &[u8]) -> (Scheme, Vec<u8>) {
    (Scheme::Ed25519, key.sign(bytes).to_bytes().to_vec())
}

fn ml_dsa_signature(key: &MlDsa87Key, bytes: &[u8]) -> (Scheme, Vec<u8>) {
    (Scheme::MlDsa87, key.sign(bytes))
}

fn manifest_text(version: &str) -> String {
    format!(
        "format = 1\nproduct = \"OnetDNS\"\nversion = \"{version}\"\n\n[[asset]]\ntarget = \"x86_64-unknown-linux-musl\"\nfile = \"OnetDNS-{version}-x86_64-unknown-linux-musl\"\nsize = 11836928\nsha256 = \"{}\"\n\n[[asset]]\ntarget = \"x86_64-pc-windows-msvc\"\nfile = \"OnetDNS-{version}-x86_64-pc-windows-msvc.exe\"\nsize = 9437184\nsha256 = \"{}\"\n",
        "ab".repeat(32),
        "cd".repeat(32)
    )
}

fn open_signed(text: &str, key: &SigningKey, tag: &str) -> Result<Manifest, ManifestError> {
    let keys = parse_keys(&ed25519_line(&signing_key(7))).expect("키 목록");
    let signatures = [ed25519_signature(key, text.as_bytes())];
    open(text.as_bytes(), &signatures, &keys, tag)
}

#[test]
fn manifest_signed_by_a_trusted_key_opens() {
    let manifest = open_signed(
        &manifest_text("0.1.0-alpha.6"),
        &signing_key(7),
        "0.1.0-alpha.6",
    )
    .expect("믿는 키로 서명한 매니페스트");
    assert_eq!(manifest.version, "0.1.0-alpha.6");
    let linux = manifest
        .asset_for("x86_64-unknown-linux-musl")
        .expect("Linux 자산");
    assert_eq!(linux.size, 11_836_928);
    assert_eq!(linux.sha256, [0xab; 32]);
    assert_eq!(
        manifest
            .asset_for("x86_64-pc-windows-msvc")
            .expect("Windows 자산")
            .file,
        "OnetDNS-0.1.0-alpha.6-x86_64-pc-windows-msvc.exe"
    );
    assert!(manifest.asset_for("aarch64-apple-darwin").is_none());
}

#[test]
fn tampered_or_foreign_signatures_are_rejected_before_parsing() {
    let text = manifest_text("0.1.0-alpha.6");
    let trusted = signing_key(7);
    let keys = parse_keys(&ed25519_line(&trusted)).expect("키 목록");
    let signature = trusted.sign(text.as_bytes()).to_bytes();
    let signed = |signature: &[u8]| [(Scheme::Ed25519, signature.to_vec())];
    let rejected = Err(ManifestError::Signature(Scheme::Ed25519));

    let mut altered = text.clone().into_bytes();
    let at = altered.iter().position(|byte| *byte == b'1').expect("숫자");
    altered[at] = b'2';
    assert_eq!(
        open(&altered, &signed(&signature), &keys, "0.1.0-alpha.6"),
        rejected
    );

    assert_eq!(
        open_signed(&text, &signing_key(8), "0.1.0-alpha.6"),
        rejected
    );

    let mut flipped = signature;
    flipped[10] ^= 1;
    assert_eq!(
        open(text.as_bytes(), &signed(&flipped), &keys, "0.1.0-alpha.6"),
        rejected
    );
    assert_eq!(
        open(
            text.as_bytes(),
            &signed(&signature[..63]),
            &keys,
            "0.1.0-alpha.6"
        ),
        rejected
    );
    assert_eq!(
        open(
            b"\xff not toml",
            &signed(&signature),
            &keys,
            "0.1.0-alpha.6"
        ),
        rejected
    );
}

#[test]
fn a_release_needs_a_signature_for_every_scheme_the_keys_use() {
    let text = manifest_text("0.1.0-alpha.6");
    let bytes = text.as_bytes();
    let (ed25519, ml_dsa) = (signing_key(7), ml_dsa_key(7));
    let both = parse_keys(&(ed25519_line(&ed25519) + &ml_dsa_line(&ml_dsa))).expect("키 목록");
    let good = [
        ed25519_signature(&ed25519, bytes),
        ml_dsa_signature(&ml_dsa, bytes),
    ];
    for (scheme, signature) in &good {
        assert_eq!(signature.len(), scheme.signature_len(), "{}", scheme.name());
    }
    assert!(open(bytes, &good, &both, "0.1.0-alpha.6").is_ok());

    let rejected =
        |signatures: &[(Scheme, Vec<u8>)]| open(bytes, signatures, &both, "0.1.0-alpha.6");
    assert_eq!(
        rejected(&good[..1]),
        Err(ManifestError::Unsigned(Scheme::MlDsa87))
    );
    assert_eq!(
        rejected(&good[1..]),
        Err(ManifestError::Unsigned(Scheme::Ed25519))
    );
    let mut flipped = good.clone();
    flipped[1].1[100] ^= 1;
    let foreign = [good[0].clone(), ml_dsa_signature(&ml_dsa_key(8), bytes)];
    let short = [good[0].clone(), (Scheme::MlDsa87, good[1].1[1..].to_vec())];
    for signatures in [flipped, foreign, short] {
        assert_eq!(
            rejected(&signatures),
            Err(ManifestError::Signature(Scheme::MlDsa87))
        );
    }

    let ed25519_only = parse_keys(&ed25519_line(&ed25519)).expect("키 목록");
    let unrelated = [good[0].clone(), (Scheme::MlDsa87, b"x".to_vec())];
    assert!(
        open(bytes, &unrelated, &ed25519_only, "0.1.0-alpha.6").is_ok(),
        "목록에 키가 없는 방식의 서명은 보지 않습니다"
    );
    let two_ml_dsa =
        parse_keys(&(ml_dsa_line(&ml_dsa_key(8)) + &ml_dsa_line(&ml_dsa))).expect("키 목록");
    assert!(
        open(bytes, &good[1..], &two_ml_dsa, "0.1.0-alpha.6").is_ok(),
        "같은 방식의 키 가운데 하나만 맞으면 됩니다"
    );
}

#[test]
fn other_contract_numbers_need_a_manual_install() {
    let text = "format = 2\nproduct = \"OnetDNS\"\nsomething_new = true\n";
    assert_eq!(
        open_signed(text, &signing_key(7), "0.2.0"),
        Err(ManifestError::Contract(2))
    );
}

#[test]
fn signed_but_malformed_manifests_are_rejected() {
    let good = manifest_text("0.1.0-alpha.6");
    let cases = [
        ("다른 태그", good.clone(), "0.1.0-alpha.7"),
        (
            "다른 제품",
            good.replace("product = \"OnetDNS\"", "product = \"Other\""),
            "0.1.0-alpha.6",
        ),
        (
            "이름 규칙 위반",
            good.replace(
                "file = \"OnetDNS-0.1.0-alpha.6-x86_64-unknown-linux-musl\"",
                "file = \"../OnetDNS\"",
            ),
            "0.1.0-alpha.6",
        ),
        (
            "Windows 확장자 누락",
            good.replace("x86_64-pc-windows-msvc.exe", "x86_64-pc-windows-msvc"),
            "0.1.0-alpha.6",
        ),
        (
            "대문자 해시",
            good.replace(&"ab".repeat(32), &"AB".repeat(32)),
            "0.1.0-alpha.6",
        ),
        (
            "크기 0",
            good.replace("size = 11836928", "size = 0"),
            "0.1.0-alpha.6",
        ),
        (
            "겹친 대상",
            good.replace("x86_64-pc-windows-msvc", "x86_64-unknown-linux-musl")
                .replace("x86_64-unknown-linux-musl.exe", "x86_64-unknown-linux-musl"),
            "0.1.0-alpha.6",
        ),
        (
            "자산 없음",
            "format = 1\nproduct = \"OnetDNS\"\nversion = \"0.1.0-alpha.6\"\n".to_string(),
            "0.1.0-alpha.6",
        ),
        (
            "버전이 아님",
            good.replace("version = \"0.1.0-alpha.6\"", "version = \"latest\""),
            "latest",
        ),
    ];
    for (name, text, tag) in cases {
        assert!(
            matches!(
                open_signed(&text, &signing_key(7), tag),
                Err(ManifestError::Invalid(_))
            ),
            "{name}"
        );
    }
}

#[test]
fn an_asset_target_keeps_to_the_characters_of_a_file_name() {
    let listed = |target: &char| {
        let file = asset_file_name("1.0.0", &target.to_string());
        let text = format!(
            "format = 1\nproduct = \"OnetDNS\"\nversion = \"1.0.0\"\n\n[[asset]]\ntarget = \"{target}\"\nfile = \"{file}\"\nsize = 1\nsha256 = \"{}\"\n",
            "ab".repeat(32)
        );
        parse(text.as_bytes()).is_ok()
    };
    let taken: String = (0..=127).map(char::from).filter(listed).collect();
    assert_eq!(
        taken,
        "-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
    );
}

#[test]
fn repository_key_list_parses() {
    trusted_keys().expect("onetdns-bin/release-keys.txt");
}

#[test]
fn key_list_rejects_malformed_lines() {
    let ed25519 = ed25519_line(&signing_key(7));
    let parsed = parse_keys(&format!(
        "# 주석\n\n{ed25519}{}",
        ml_dsa_line(&ml_dsa_key(7))
    ))
    .expect("올바른 목록");
    assert_eq!(parsed.schemes().collect::<Vec<_>>(), Scheme::ALL);

    let hex = ed25519.trim_end().trim_start_matches("Ed25519 ");
    for bad in [
        format!("Ed25519 {}\n", hex.to_uppercase()),
        format!("{hex}\n"),
        "Ed25519 abcd\n".to_string(),
        format!("Ed25519 {hex} # 끝 주석\n"),
        format!("Ed25519  {hex}\n"),
        format!("Ed448 {hex}\n"),
        format!("ML-DSA-87 {hex}\n"),
        "# 키 없음\n".to_string(),
    ] {
        assert!(parse_keys(&bad).is_err(), "{bad:?}");
    }
}
