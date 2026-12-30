//! QUIC variable-length integers. The top two bits of the first byte give the length: 1, 2, 4 or 8
//! bytes.
//!
//! Reading accepts non-minimal encodings; writing always uses the shortest one.

pub const MAX_LEN: usize = 8;
pub const MAX: u64 = (1 << 62) - 1;

/// Returns the value and the bytes consumed; None when truncated.
pub fn read(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    let mut val = (first & 0x3f) as u64;
    for i in 1..len {
        val = (val << 8) | *buf.get(i)? as u64;
    }
    Some((val, len))
}

pub fn write(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub const fn len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

#[cfg(test)]
#[path = "../tests/unit/varint.rs"]
mod tests;
