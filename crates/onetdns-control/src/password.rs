use hmac::{Hmac, Mac};
use onetdns_core::{from_hex, to_hex, MutexExt};
use sha2::Sha256;
use std::sync::{LazyLock, Mutex};

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_ITERS: u32 = 600_000;
/// Raising it would lock out passwords that older versions stored.
const MIN_ITERS: u32 = 100_000;
const SALT_LEN: usize = 16;
const HLEN: usize = 32;
/// All CPUs but one, and one slot a caller, as anyone can try to sign in.
static KDF_SLOTS: LazyLock<Mutex<Box<[Option<Option<[u8; 32]>>]>>> = LazyLock::new(|| {
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    Mutex::new(vec![None; cpus.saturating_sub(1).max(1)].into_boxed_slice())
});

pub(crate) struct KdfSlot(usize);

impl KdfSlot {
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

/// The password keys the HMAC once, so its length costs one pass.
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

/// NIST SP 800-63B-4's minimum where the password is the only factor.
pub const MIN_PASSWORD_CHARS: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordError {
    TooShort,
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

/// Checks the length rules here, so no caller can store a hash nobody can sign in with.
pub fn hash_password(pw: &str) -> Result<String, PasswordError> {
    hash_password_with_acquire(pw, || KdfSlot::acquire(None))
}

fn hash_password_with_acquire(
    pw: &str,
    acquire: impl FnOnce() -> Option<KdfSlot>,
) -> Result<String, PasswordError> {
    check_new_password(pw)?;
    let _guard = acquire().ok_or(PasswordError::Busy)?;
    Ok(derive_password_hash(pw))
}

pub fn check_new_password(pw: &str) -> Result<(), PasswordError> {
    if pw.chars().count() < MIN_PASSWORD_CHARS {
        return Err(PasswordError::TooShort);
    }
    Ok(())
}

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

/// Without a stored hash it still derives one, so an unknown name takes as long.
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
        Some(i) if i >= MIN_ITERS => i,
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

pub(crate) fn new_session_token() -> String {
    to_hex(&onetdns_core::rng::random_array::<32>())
}

/// Constant time: an early return would reveal the right hash byte by byte.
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
#[path = "../tests/unit/password.rs"]
mod tests;
