//! Connection IDs.

use std::ops::Deref;

/// The longest QUIC version 1 allows.
pub const MAX_CID_LEN: usize = 20;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cid {
    /// Zeros past `len`.
    bytes: [u8; MAX_CID_LEN],
    len: u8,
}

impl Cid {
    /// None when `id` is longer than QUIC version 1 allows.
    pub fn new(id: &[u8]) -> Option<Self> {
        let mut bytes = [0; MAX_CID_LEN];
        bytes.get_mut(..id.len())?.copy_from_slice(id);
        Some(Self {
            bytes,
            len: id.len() as u8,
        })
    }
}

impl Deref for Cid {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[cfg(test)]
#[path = "../tests/unit/cid.rs"]
mod tests;
