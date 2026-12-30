use super::*;

/// KDF slots are process-wide and shared with other tests that sign in during the same run, so
/// a single attempt would measure contention, not the code under test.
fn acquire_eventually(caller: Option<[u8; 32]>) -> KdfSlot {
    loop {
        match KdfSlot::acquire(caller) {
            Some(slot) => return slot,
            None => std::thread::yield_now(),
        }
    }
}

fn verify_password_eventually(pw: &str, stored: &str) -> bool {
    verify_password(&acquire_eventually(None), pw, Some(stored))
}

fn hash_password_eventually(pw: &str) -> Result<String, PasswordError> {
    loop {
        match hash_password(pw) {
            Err(PasswordError::Busy) => std::thread::yield_now(),
            result => return result,
        }
    }
}

#[test]
fn hash_verify_roundtrip() {
    let h = hash_password_eventually("correct horse battery staple").unwrap();
    assert!(h.starts_with("pbkdf2-sha256$600000$"));
    assert!(verify_password_eventually(
        "correct horse battery staple",
        &h
    ));
    assert!(!verify_password_eventually("wrong password", &h));
}

#[test]
fn distinct_salts_distinct_hashes() {
    let a = derive_password_hash("same");
    let b = derive_password_hash("same");
    assert_ne!(a, b, "임의 솔트로 해시가 달라야 함");
    assert!(verify_password_eventually("same", &a));
    assert!(verify_password_eventually("same", &b));
}

#[test]
/// A stored account that cannot sign in has no recovery after the first account is created. The
/// long password is about as large as the longest control API request body.
fn every_accepted_password_can_sign_in() {
    // Multi-byte, so a length counted in bytes would pass the short one.
    let short = "가".repeat(MIN_PASSWORD_CHARS - 1);
    assert_eq!(
        hash_password_eventually(&short),
        Err(PasswordError::TooShort)
    );
    assert!(hash_password_eventually(&"가".repeat(MIN_PASSWORD_CHARS)).is_ok());
    let long = "😀".repeat(256 * 1024);
    let hash = hash_password_eventually(&long).unwrap();
    assert!(verify_password_eventually(&long, &hash));
}

#[test]
/// The setup and password-change fields hint at the minimum enforced here.
fn the_dashboard_hints_the_enforced_minimum() {
    let page = include_str!("../../dashboard/index.html");
    let hint = format!("placeholder=\"{MIN_PASSWORD_CHARS}자 이상\"");
    assert_eq!(page.matches(&hint).count(), 2, "{hint}");
}

#[test]
fn hashing_respects_the_kdf_limit() {
    assert_eq!(
        hash_password_with_acquire("correct horse battery staple", || None),
        Err(PasswordError::Busy)
    );
}

#[test]
fn rejects_malformed() {
    assert!(!verify_password_eventually("x", "not-a-hash"));
    assert!(!verify_password_eventually("x", "pbkdf2-sha256$abc$00$00"));
    assert!(!verify_password_eventually("x", "pbkdf2-sha256$1000$zz$00"));
}

#[test]
/// Checks PBKDF2 against a published vector.
fn pbkdf2_rfc_style_vector() {
    let mut dk = [0u8; 32];
    pbkdf2(b"password", b"salt", 1, &mut dk);
    assert_eq!(
        to_hex(&dk),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
}

#[test]
fn rejects_salts_and_hashes_of_the_wrong_length() {
    assert!(!verify_password_eventually(
        "x",
        "pbkdf2-sha256$100000$00$00"
    ));
    let huge = format!("pbkdf2-sha256$100000${}${}", "00".repeat(1024), "$00");
    assert!(!verify_password_eventually("x", &huge));
}

#[test]
/// Otherwise one caller sending wrong passwords back to back keeps every other check waiting.
fn a_caller_holds_one_kdf_slot_at_a_time() {
    let caller = Some([7; 32]);
    let held = acquire_eventually(caller);
    assert!(
        KdfSlot::acquire(caller).is_none(),
        "한 호출자가 KDF 슬롯을 둘 이상 잡으면 안 됩니다"
    );
    drop(held);
    drop(acquire_eventually(caller));
}
