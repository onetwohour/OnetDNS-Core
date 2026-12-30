//! DNS messages over a byte stream, each behind its two-byte length, and what a read cuts short.

use crate::ForwardError;

/// `message` behind its length. BadResponse for one too long to be a DNS message.
pub(crate) fn framed(message: &[u8]) -> Result<Vec<u8>, ForwardError> {
    let len = u16::try_from(message.len()).map_err(|_| ForwardError::BadResponse)?;
    let mut framed = Vec::with_capacity(2 + message.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    Ok(framed)
}

/// Hands `take` what `rest` holds followed by `data`. `take` returns how many bytes it is done
/// with, and `rest` keeps the others for the next call.
pub(crate) fn carry(
    rest: &mut Vec<u8>,
    data: &[u8],
    take: impl FnOnce(&[u8]) -> Result<usize, ForwardError>,
) -> Result<(), ForwardError> {
    if rest.is_empty() {
        let taken = take(data)?;
        rest.extend_from_slice(&data[taken..]);
    } else {
        rest.extend_from_slice(data);
        let taken = take(rest)?;
        rest.drain(..taken);
    }
    Ok(())
}

/// The message at the front of `bytes`, once it is whole.
pub(crate) fn first(bytes: &[u8]) -> Option<&[u8]> {
    let (&len, rest) = bytes.split_first_chunk()?;
    rest.get(..usize::from(u16::from_be_bytes(len)))
}

/// Hands each whole message at the front of `bytes` to `each`, and returns how many bytes those are
/// with their lengths.
pub(crate) fn messages(
    bytes: &[u8],
    mut each: impl FnMut(&[u8]) -> Result<(), ForwardError>,
) -> Result<usize, ForwardError> {
    let mut taken = 0;
    while let Some(message) = first(&bytes[taken..]) {
        each(message)?;
        taken += 2 + message.len();
    }
    Ok(taken)
}

#[cfg(test)]
#[path = "../tests/unit/framing.rs"]
mod tests;
