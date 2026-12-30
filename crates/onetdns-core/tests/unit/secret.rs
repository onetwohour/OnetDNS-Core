use super::*;

#[test]
fn clone_shares_storage_and_debug_redacts() {
    let secret = SecretString::from("top-secret");
    let clone = secret.clone();

    assert_eq!(secret.as_ptr(), clone.as_ptr());
    assert_eq!(format!("{secret:?}"), "<redacted>");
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
