//! Dashboard password hashing with PBKDF2-HMAC-SHA256. The iteration count is stored in the hash
//! string, so it can grow later without breaking older hashes.
//!
//! Verification is CPU-heavy and reachable before authentication, so concurrent runs are capped;
//! otherwise login attempts alone could stall the server.

use hmac::{Hmac, Mac};
use onetdns_core::{from_hex, to_hex, MutexExt};
use sha2::Sha256;
use std::sync::{LazyLock, Mutex};

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_ITERS: u32 = 600_000;
/// Stored hashes below this are refused. No version ever stored fewer, so raising it would lock out
/// passwords set by older versions.
const MIN_ITERS: u32 = 100_000;
/// So a tampered stored value cannot burn this server's CPU.
const MAX_ITERS: u32 = 1_000_000;
const SALT_LEN: usize = 16;
const HLEN: usize = 32;
/// Who holds each slot: a caller's key, or `None` for a caller without one. A key holds one slot
/// at most, so one caller cannot keep everyone else's password checks waiting. One slot per CPU but
/// one, so login attempts cannot take every CPU from serving.
static KDF_SLOTS: LazyLock<Mutex<Box<[Option<Option<[u8; 32]>>]>>> = LazyLock::new(|| {
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    Mutex::new(vec![None; cpus.saturating_sub(1).max(1)].into_boxed_slice())
});

/// One KDF slot, held until dropped.
pub(crate) struct KdfSlot(usize);

impl KdfSlot {
    /// `None` when every slot is taken or `caller` already holds one.
    pub(crate) fn acquire(caller: Option<[u8; 32]>) -> Option<Self> {
        let mut slots = KDF_SLOTS.lock_recover();
        if caller.is_some() && slots.contains(&Some(caller)) {
            return None;
        }
        let free = slots.iter().position(Option::is_none)?;
        slots[free] = Some(caller);
        Some(Self(free))
    }
}

impl Drop for KdfSlot {
    fn drop(&mut self) {
        KDF_SLOTS.lock_recover()[self.0] = None;
    }
}

/// The password keys the HMAC once and the keyed state is cloned per iteration, so its length costs
/// one pass whatever the iteration count.
fn pbkdf2(password: &[u8], salt: &[u8], iters: u32, out: &mut [u8]) {
    let iters = iters.max(1);
    let blocks = out.len().div_ceil(HLEN);
    let template = HmacSha256::new_from_slice(password).expect("HMAC accepts any key length");
    for block in 1..=blocks {
        let mut mac = template.clone();
        mac.update(salt);
        mac.update(&(block as u32).to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iters {
            let mut mac = template.clone();
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        let start = (block - 1) * HLEN;
        let end = (start + HLEN).min(out.len());
        out[start..end].copy_from_slice(&t[..end - start]);
    }
}

/// NIST SP 800-63B-4 requires this of a password that is the only authentication factor, as here.
/// Checked only when a password is set, so passwords stored under a lower minimum still sign in.
pub const MIN_PASSWORD_CHARS: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordError {
    TooShort,
    /// No KDF slot free; cannot hash right now.
    Busy,
}

impl std::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasswordError::TooShort => write!(
                f,
                "Password must be at least {MIN_PASSWORD_CHARS} characters"
            ),
            PasswordError::Busy => write!(f, "Too many password checks. Try again shortly"),
        }
    }
}

/// Stores salt and iteration count in the result. Length rules are checked here; left to each
/// caller, one forgotten check would store a hash nobody can sign in with. Shares the verification
/// concurrency cap, since creating the first account is reachable before authentication.
pub fn hash_password(pw: &str) -> Result<String, PasswordError> {
    hash_password_with_acquire(pw, || KdfSlot::acquire(None))
}

/// `acquire` is replaced in tests to simulate saturation.
fn hash_password_with_acquire(
    pw: &str,
    acquire: impl FnOnce() -> Option<KdfSlot>,
) -> Result<String, PasswordError> {
    check_new_password(pw)?;
    let _guard = acquire().ok_or(PasswordError::Busy)?;
    Ok(derive_password_hash(pw))
}

/// hash_password checks the same; for callers that want to reject early, before expensive work.
pub fn check_new_password(pw: &str) -> Result<(), PasswordError> {
    if pw.chars().count() < MIN_PASSWORD_CHARS {
        return Err(PasswordError::TooShort);
    }
    Ok(())
}

/// Without the length rules.
fn derive_password_hash(pw: &str) -> String {
    let salt = onetdns_core::rng::random_array::<SALT_LEN>();
    let mut dk = [0u8; HLEN];
    pbkdf2(pw.as_bytes(), &salt, DEFAULT_ITERS, &mut dk);
    format!(
        "pbkdf2-sha256${}${}${}",
        DEFAULT_ITERS,
        to_hex(&salt),
        to_hex(&dk)
    )
}

/// Runs in the caller's `_slot`, so the check stays within the cap. Checks that the stored
/// iteration count is in range first; the comparison is constant-time. With no stored hash, for a
/// name that is not an account, it still derives one, so the answer takes as long.
pub(crate) fn verify_password(_slot: &KdfSlot, pw: &str, stored: Option<&str>) -> bool {
    let Some(stored) = stored else {
        let mut dk = [0u8; HLEN];
        pbkdf2(pw.as_bytes(), &[0; SALT_LEN], DEFAULT_ITERS, &mut dk);
        std::hint::black_box(dk);
        return false;
    };
    let mut parts = stored.split('$');
    if parts.next() != Some("pbkdf2-sha256") {
        return false;
    }
    let iters: u32 = match parts.next().and_then(|s| s.parse().ok()) {
        Some(i) if (MIN_ITERS..=MAX_ITERS).contains(&i) => i,
        _ => return false,
    };
    let salt_hex = match parts.next() {
        Some(value) if value.len() == SALT_LEN * 2 => value,
        _ => return false,
    };
    let expect_hex = match parts.next() {
        Some(value) if value.len() == HLEN * 2 => value,
        _ => return false,
    };
    if parts.next().is_some() {
        return false;
    }
    let (Some(salt), Some(expect)) = (from_hex(salt_hex), from_hex(expect_hex)) else {
        return false;
    };
    let mut dk = [0u8; HLEN];
    pbkdf2(pw.as_bytes(), &salt, iters, &mut dk);
    ct_eq(&dk, &expect)
}

/// From the RNG, so it cannot be predicted.
pub(crate) fn new_session_token() -> String {
    to_hex(&onetdns_core::rng::random_array::<32>())
}

/// Constant-time. Do not add an early return: timing would reveal the right hash byte by byte.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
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
        let page = include_str!("../dashboard/index.html");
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
    /// A tampered value must not burn CPU.
    fn rejects_unbounded_work_parameters() {
        assert!(!verify_password_eventually("x", "pbkdf2-sha256$4294967295$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000"));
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
}
