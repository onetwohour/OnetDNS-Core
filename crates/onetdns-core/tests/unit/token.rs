use super::*;

const TOKEN: &str = "000102030405060708090a0b0c0d0e0f";

#[test]
fn a_token_is_listed_by_the_hash_of_its_bits() {
    let identity = TokenIdentity::of(TOKEN).unwrap();
    let mut expected = TOKEN_PREFIX.to_string();
    crate::push_hex(
        &mut expected,
        &Sha256::digest(crate::from_hex(TOKEN).unwrap()),
    );
    assert_eq!(identity.as_str(), expected);
    assert_eq!(
        TokenIdentity::of(&TOKEN.to_ascii_uppercase()),
        Some(identity),
        "대소문자만 다른 토큰은 같은 토큰입니다"
    );
    assert!(is_token_identity(identity.as_str()));
    assert_eq!(
        crate::canonical_client_id(identity.as_str()),
        identity.as_str(),
        "설정에 적힌 신원과 문자열로 비교하므로 이미 정규 표기여야 합니다"
    );
}

#[test]
fn a_new_token_is_listed_by_the_identity_it_comes_with() {
    let (token, identity) = new_token().unwrap();
    assert_eq!(TokenIdentity::of(&token), Some(identity));
    assert_eq!(token, token.to_ascii_lowercase());
    assert_ne!(new_token().unwrap().0, token, "토큰마다 새 난수여야 합니다");
}

#[test]
fn only_32_hex_digits_make_a_token() {
    for token in [
        "",
        &TOKEN[1..],
        &format!("{TOKEN}0"),
        &format!("{}g", &TOKEN[1..]),
        "kids-tablet",
    ] {
        assert_eq!(TokenIdentity::of(token), None, "{token}");
    }
}

#[test]
fn only_the_prefix_and_a_whole_lowercase_hash_make_a_token_identity() {
    let hash = "a".repeat(64);
    assert!(is_token_identity(&format!("token:{hash}")));
    for id in [
        format!("token:{}", &hash[1..]),
        format!("token:{hash}0"),
        format!("token:{}", "A".repeat(64)),
        format!("token:{}", "g".repeat(64)),
        format!("token:{TOKEN}"),
        format!("mtls:{hash}"),
        hash,
    ] {
        assert!(!is_token_identity(&id), "{id}");
    }
}
