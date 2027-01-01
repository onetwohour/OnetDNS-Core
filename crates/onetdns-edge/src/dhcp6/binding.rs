use super::message::{valid_duid, MAX_DUID_LEN};

pub(super) struct Ia {
    bytes: [u8; MAX_DUID_LEN + 4],
    len: usize,
}

impl Ia {
    pub(super) fn new(duid: &[u8], iaid: [u8; 4]) -> Option<Self> {
        if !valid_duid(duid) {
            return None;
        }
        let len = duid.len() + iaid.len();
        let mut bytes = [0; MAX_DUID_LEN + 4];
        bytes[..duid.len()].copy_from_slice(duid);
        bytes[duid.len()..len].copy_from_slice(&iaid);
        Some(Self { bytes, len })
    }

    pub(super) fn key(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub(super) fn split_key(key: &[u8]) -> (&[u8], [u8; 4]) {
    let (duid, iaid) = key.split_last_chunk().expect("a key ends with an IAID");
    (duid, *iaid)
}

pub(super) struct Binding {
    pub(super) ip: u128,
    /// Uptime second, so setting the wall clock neither ends nor stretches a lease.
    pub(super) expiry: u64,
    pub(super) leased: bool,
}
