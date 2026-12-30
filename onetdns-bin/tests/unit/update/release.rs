use super::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const TARGET: &str = "x86_64-unknown-linux-musl";

fn v(text: &str) -> Version {
    Version::parse(text).unwrap_or_else(|| panic!("{text} 를 읽지 못했습니다"))
}

fn newest(body: &str, current: &str, channel: UpdateChannel) -> Option<Option<Version>> {
    let listing = Resp::parsed(format!("HTTP/1.1 200 OK\r\n\r\n{body}").as_bytes());
    newest_candidate(listing, &v(current), channel).ok()
}

/// With other fields, like a GitHub response.
fn listing(tags: &[&str]) -> String {
    let items: Vec<String> = tags
        .iter()
        .map(|tag| {
            format!(
                "{{\"tag_name\":{},\"name\":\"OnetDNS {tag}\",\"prerelease\":false,\"assets\":[{{\"name\":\"x\",\"browser_download_url\":\"https://example.invalid/x\"}}]}}",
                onetdns_core::json::escape(tag)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

/// Unrelated to the release key.
fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

fn keys() -> TrustedKeys {
    let key = onetdns_core::to_hex(signing_key().verifying_key().as_bytes());
    manifest::parse_keys(&format!("Ed25519 {key}\n")).expect("키 목록")
}

fn signed(key: &SigningKey, text: &str) -> Vec<(Scheme, Vec<u8>)> {
    vec![(
        Scheme::Ed25519,
        key.sign(text.as_bytes()).to_bytes().to_vec(),
    )]
}

fn manifest_for(version: &str, target: &str, executable: &[u8]) -> String {
    format!(
        "format = 1\nproduct = \"OnetDNS\"\nversion = \"{version}\"\n\n[[asset]]\ntarget = \"{target}\"\nfile = \"{}\"\nsize = {}\nsha256 = \"{}\"\n",
        manifest::asset_file_name(version, target),
        executable.len(),
        onetdns_core::to_hex(&Sha256::digest(executable))
    )
}

#[test]
fn newest_candidate_follows_the_version_rules() {
    let tags = listing(&[
        "v0.1.0-alpha.7",
        "v0.2.0-beta.1",
        "v0.1.0-alpha.12",
        "v0.1.0",
        "v0.0.9",
        "nightly",
        "0.9.0",
        "v1.0.0+build.5",
        "v01.0.0",
    ]);
    use UpdateChannel::{Alpha, Stable};
    assert_eq!(
        newest(&tags, "0.0.9", Alpha),
        Some(Some(v("0.2.0-beta.1"))),
        "알파 채널은 시험판과 정식판을 모두 봅니다"
    );
    assert_eq!(
        newest(&tags, "0.0.9", Stable),
        Some(Some(v("0.1.0"))),
        "정식판 채널은 시험판으로 가지 않습니다"
    );
    assert_eq!(
        newest(&tags, "0.1.0-alpha.5", Stable),
        Some(Some(v("0.1.0"))),
        "시험판을 쓰다가 정식판 채널로 바꾸면 다음 정식판을 기다립니다"
    );
    assert_eq!(
        newest(&tags, "0.2.0-beta.1", Alpha),
        Some(None),
        "같은 버전으로는 가지 않습니다"
    );
    assert_eq!(newest(&listing(&[]), "0.1.0", Alpha), Some(None));
}

#[test]
fn malformed_listings_fail_the_check() {
    use UpdateChannel::Stable;
    for body in ["{\"message\":\"API rate limit exceeded\"}", "not json", ""] {
        assert_eq!(newest(body, "0.1.0", Stable), None, "{body:?}");
    }
    let nameless = "[{\"tag_name\":7},{\"name\":\"v9.0.0\"}]";
    assert_eq!(
        newest(nameless, "0.1.0", Stable),
        Some(None),
        "태그 이름이 문자열이 아닌 항목은 건너뜁니다"
    );
}

#[test]
fn signed_release_with_this_target_is_available() {
    let text = manifest_for("0.1.0", TARGET, b"new executable");
    let finding = open_release(
        Some(text.as_bytes()),
        &signed(&signing_key(), &text),
        "0.1.0",
        TARGET,
        &keys(),
    );
    let Ok(Finding::Available(release)) = finding else {
        panic!("설치할 수 있는 릴리스여야 합니다: {finding:?}");
    };
    assert_eq!(release.version, "0.1.0");
    assert_eq!(release.asset.target, TARGET);
}

#[test]
/// Releases without a manifest or signature, with another contract number, or without an
/// executable for this target.
fn releases_this_build_cannot_install_need_a_manual_install() {
    let keys = keys();
    let sign = |text: &str| signed(&signing_key(), text);

    let text = manifest_for("0.1.0", TARGET, b"x");
    let other_target = manifest_for("0.1.0", "aarch64-apple-darwin", b"x");
    let other_contract = "format = 2\nproduct = \"OnetDNS\"\n";
    let cases: [(&str, Option<&str>, Vec<(Scheme, Vec<u8>)>); 4] = [
        ("매니페스트 없음", None, Vec::new()),
        ("서명 없음", Some(&text), Vec::new()),
        ("다른 계약 번호", Some(other_contract), sign(other_contract)),
        (
            "이 대상의 실행 파일 없음",
            Some(&other_target),
            sign(&other_target),
        ),
    ];
    for (name, manifest, signatures) in cases {
        assert!(
            matches!(
                open_release(manifest.map(str::as_bytes), &signatures, "0.1.0", TARGET, &keys),
                Ok(Finding::Manual { ref version, .. }) if version == "0.1.0"
            ),
            "{name}"
        );
    }
    assert!(matches!(
        open_release(Some(text.as_bytes()), &sign(&text), "0.1.0", TARGET, &keys),
        Ok(Finding::Available(_))
    ));
}

#[test]
fn foreign_signatures_fail_the_check() {
    let text = manifest_for("0.1.0", TARGET, b"x");
    let foreign = signed(&SigningKey::from_bytes(&[10; 32]), &text);
    assert!(open_release(Some(text.as_bytes()), &foreign, "0.1.0", TARGET, &keys()).is_err());
}

#[test]
fn addresses_come_from_the_fixed_repository() {
    assert_eq!(
        asset_url("0.1.0-alpha.6", manifest::MANIFEST_FILE),
        "https://github.com/onetwohour/OnetDNS-Core/releases/download/v0.1.0-alpha.6/OnetDNS-release.toml"
    );
    assert_eq!(
        release_page("0.1.0"),
        "https://github.com/onetwohour/OnetDNS-Core/releases/tag/v0.1.0"
    );
}
