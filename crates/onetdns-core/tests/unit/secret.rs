use super::*;

#[test]
fn clone_shares_storage_and_debug_redacts() {
    let secret = SecretString::from("top-secret");
    let clone = secret.clone();

    assert_eq!(secret.as_ptr(), clone.as_ptr());
    assert_eq!(format!("{secret:?}"), "<redacted>");
}

#[test]
fn a_comparison_covers_every_byte_and_the_length() {
    assert!(ct_eq(b"secret", b"secret"));
    for other in ["Secret", "secreT", "secre", "secrets", ""] {
        assert!(!ct_eq(b"secret", other.as_bytes()), "{other}");
        assert!(!ct_eq(other.as_bytes(), b"secret"), "{other}");
    }
}

#[test]
fn url_credentials_end_at_the_last_at_sign_before_the_path() {
    let split = split_url_credentials;
    assert_eq!(split("u:p@h:1/db?x=1"), (Some("u:p"), "h:1/db?x=1"));
    assert_eq!(split("u:p?q#r@h/db"), (Some("u:p?q#r"), "h/db"));
    assert_eq!(split("u:p@q@h"), (Some("u:p@q"), "h"));
    assert_eq!(split("h/db?a=b@c"), (None, "h/db?a=b@c"));
    assert_eq!(split("u:p/q@h/db"), (None, "u:p/q@h/db"));
}
