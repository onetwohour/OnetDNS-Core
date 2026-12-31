use std::io;
use std::ops::Range;

pub(super) enum Output {
    Landed(Range<usize>),
    Waiting { bytes: Vec<u8>, sent: usize },
}

impl Default for Output {
    fn default() -> Self {
        Self::Landed(0..0)
    }
}

impl Output {
    pub(super) fn waiting(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::default();
        }
        Self::Waiting {
            bytes: bytes.to_vec(),
            sent: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        matches!(self, Self::Landed(range) if range.is_empty())
    }

    pub(super) fn held(&self) -> usize {
        match self {
            Self::Landed(_) => 0,
            Self::Waiting { bytes, .. } => bytes.capacity(),
        }
    }

    pub(super) fn extend<T>(
        &mut self,
        landed: &mut Vec<u8>,
        write: impl FnOnce(&mut Vec<u8>) -> T,
    ) -> T {
        let range = match self {
            Self::Waiting { bytes, .. } => return write(bytes),
            Self::Landed(range) => range,
        };
        let end = landed.len();
        if range.start == range.end {
            *range = end..end;
        }
        if range.end == end {
            let result = write(landed);
            range.end = landed.len();
            return result;
        }
        *self = Self::waiting(&landed[range.clone()]);
        self.extend(landed, write)
    }

    pub(super) fn send(
        &mut self,
        landed: &[u8],
        write: impl FnOnce(&[u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let count = match self {
            Self::Landed(range) => {
                let landed = &landed[range.clone()];
                let count = write(landed)?;
                *self = Self::waiting(&landed[count..]);
                return Ok(count);
            }
            Self::Waiting { bytes, sent } => {
                let count = write(&bytes[*sent..])?;
                *sent += count;
                if *sent < bytes.len() {
                    return Ok(count);
                }
                count
            }
        };
        *self = Self::default();
        Ok(count)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/stream/connection/output.rs"]
mod tests;
