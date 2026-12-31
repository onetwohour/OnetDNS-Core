/// Panics if the source fails: predictable values would be worse.
pub fn fill_random(buf: &mut [u8]) {
    try_fill_random(buf).expect("The OS secure random source is unavailable");
}

pub fn try_fill_random(buf: &mut [u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        try_fill_windows(buf)
    }
    #[cfg(not(windows))]
    {
        try_fill_urandom(buf)
    }
}

pub fn random_array<const N: usize>() -> [u8; N] {
    try_random_array().expect("The OS secure random source is unavailable")
}

pub fn try_random_array<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut a = [0u8; N];
    try_fill_random(&mut a)?;
    Ok(a)
}

const EPHEMERAL_RANDOM_BUFFER_LEN: usize = 1_024;

/// Unused bytes stay in memory, so never for key material.
struct EphemeralRandomBuffer {
    bytes: [u8; EPHEMERAL_RANDOM_BUFFER_LEN],
    cursor: usize,
}

impl EphemeralRandomBuffer {
    const fn empty() -> Self {
        Self {
            bytes: [0; EPHEMERAL_RANDOM_BUFFER_LEN],
            cursor: EPHEMERAL_RANDOM_BUFFER_LEN,
        }
    }
}

thread_local! {
    static EPHEMERAL_RANDOM: std::cell::RefCell<EphemeralRandomBuffer> =
        const { std::cell::RefCell::new(EphemeralRandomBuffer::empty()) };
}

/// Never for keys or nonces.
pub fn fill_ephemeral_random(out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    if out.len() > EPHEMERAL_RANDOM_BUFFER_LEN {
        fill_random(out);
        return;
    }
    EPHEMERAL_RANDOM.with(|slot| {
        let mut state = slot.borrow_mut();
        if state.bytes.len() - state.cursor < out.len() {
            fill_random(&mut state.bytes);
            state.cursor = 0;
            #[cfg(test)]
            tests::REFILLS.with(|count| count.set(count.get() + 1));
        }
        let end = state.cursor + out.len();
        out.copy_from_slice(&state.bytes[state.cursor..end]);
        state.cursor = end;
    });
}

/// Never for keys or nonces.
pub fn ephemeral_random_array<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    fill_ephemeral_random(&mut out);
    out
}

/// By flag instead of a handle, so there is no initialization to fail.
#[cfg(windows)]
fn try_fill_windows(buf: &mut [u8]) -> std::io::Result<()> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    if buf.is_empty() {
        return Ok(());
    }

    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: the pointer and length are chunk's own, and the length fits u32.
        let rc = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::other(format!(
                "BCryptGenRandom failed (NTSTATUS {rc:#x})"
            )));
        }
    }
    Ok(())
}

/// Opened once, or the source would be lost when descriptors run out.
#[cfg(not(windows))]
fn try_fill_urandom(buf: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    use std::sync::OnceLock;

    static URANDOM: OnceLock<std::fs::File> = OnceLock::new();
    if URANDOM.get().is_none() {
        let file = std::fs::File::open("/dev/urandom")?;
        let _ = URANDOM.set(file);
    }
    let mut file = URANDOM
        .get()
        .ok_or_else(|| std::io::Error::other("Could not initialize the OS random device"))?;
    file.read_exact(buf)
}

#[cfg(test)]
#[path = "../tests/unit/rng.rs"]
mod tests;
