use super::*;

use std::time::{Duration, Instant};

use crate::testing::alone_with_kdf;

fn verifies(password: &str, stored: &str) -> bool {
    alone_with_kdf(|| verify_password(&KdfSlot::acquire(None).unwrap(), password, Some(stored)))
}

fn hashed(password: &str) -> Result<String, PasswordError> {
    alone_with_kdf(|| hash_password(password))
}

#[test]
fn hash_verify_roundtrip() {
    let h = hashed("correct horse battery staple").unwrap();
    assert!(h.starts_with("pbkdf2-sha256$600000$"));
    assert!(verifies("correct horse battery staple", &h));
    assert!(!verifies("wrong password", &h));
}

#[test]
fn an_unknown_name_takes_a_whole_derivation() {
    fn took(work: impl FnOnce()) -> Duration {
        let started = Instant::now();
        work();
        started.elapsed()
    }
    let part = || {
        std::hint::black_box(derive("password", &[0; SALT_LEN], DEFAULT_ITERS / 10));
    };
    let (part, whole) = alone_with_kdf(|| {
        let slot = KdfSlot::acquire(None).unwrap();
        let part = (0..3).map(|_| took(part)).min().unwrap();
        let whole = took(|| assert!(!verify_password(&slot, "password", None)));
        (part, whole)
    });
    assert!(whole > part, "{whole:?} <= {part:?}");
}

#[test]
fn distinct_salts_distinct_hashes() {
    let a = derive_password_hash("same");
    let b = derive_password_hash("same");
    assert_ne!(a, b, "임의 솔트로 해시가 달라야 함");
    assert!(verifies("same", &a));
    assert!(verifies("same", &b));
}

#[test]
fn every_accepted_password_can_sign_in() {
    // Multi-byte, so a length counted in bytes would pass the short one.
    let short = "가".repeat(MIN_PASSWORD_CHARS - 1);
    assert_eq!(hashed(&short), Err(PasswordError::TooShort));
    assert!(hashed(&"가".repeat(MIN_PASSWORD_CHARS)).is_ok());
    let long = "😀".repeat(256 * 1024);
    let hash = hashed(&long).unwrap();
    assert!(verifies(&long, &hash));
}

#[test]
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
fn a_hash_stored_with_another_count_still_signs_in() {
    let stored = "pbkdf2-sha256$100000$000102030405060708090a0b0c0d0e0f$c8d122ecdb9477cd48a6b1750c5985c0b8b05158d040d20517ccdb49865de436";
    assert!(verifies("correct horse battery", stored));
    assert!(!verifies("correct horse batterz", stored));
}

#[test]
fn rejects_malformed() {
    assert!(!verifies("x", "not-a-hash"));
    assert!(!verifies("x", "pbkdf2-sha256$abc$00$00"));
    assert!(!verifies("x", "pbkdf2-sha256$1000$zz$00"));
}

#[test]
fn rejects_salts_and_hashes_of_the_wrong_length() {
    assert!(!verifies("x", "pbkdf2-sha256$100000$00$00"));
    let huge = format!("pbkdf2-sha256$100000${}${}", "00".repeat(1024), "$00");
    assert!(!verifies("x", &huge));
}

#[test]
fn a_caller_holds_one_kdf_slot_at_a_time() {
    let caller = Some([7; 32]);
    let (second, next) = alone_with_kdf(|| {
        let held = KdfSlot::acquire(caller).unwrap();
        let second = KdfSlot::acquire(caller).is_some();
        drop(held);
        (second, KdfSlot::acquire(caller).is_some())
    });
    assert!(!second, "한 호출자가 KDF 슬롯을 둘 이상 잡으면 안 됩니다");
    assert!(next, "놓은 KDF 슬롯을 다시 잡지 못했습니다");
}
