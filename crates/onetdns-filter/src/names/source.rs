#[derive(Debug, Default)]
pub(crate) struct SourceTable {
    len: usize,
    /// Zero while every name has the source `first`.
    width: usize,
    first: u32,
    bytes: Vec<u8>,
}

/// All ones stand for `u32::MAX`, a name of no source.
fn width(source: u32) -> usize {
    match source {
        0..=0xfe | u32::MAX => 1,
        0xff..=0xfffe => 2,
        _ => 4,
    }
}

impl SourceTable {
    pub(crate) fn uniform(source: u32, len: usize) -> Self {
        Self {
            len,
            first: source,
            ..Self::default()
        }
    }

    pub(crate) fn from_bytes(width: usize, bytes: Vec<u8>) -> Option<Self> {
        let whole = matches!(width, 1 | 2 | 4) && bytes.len() % width == 0;
        whole.then(|| Self {
            len: bytes.len() / width,
            width,
            first: 0,
            bytes,
        })
    }

    pub(crate) fn push(&mut self, source: u32) {
        if self.len == 0 {
            self.first = source;
        }
        if self.width != 0 || source != self.first {
            self.widen(width(source));
            let source = source.to_le_bytes();
            self.bytes.extend_from_slice(&source[..self.width]);
        }
        self.len += 1;
    }

    fn widen(&mut self, new: usize) {
        let new = match self.width {
            0 => new.max(width(self.first)),
            known if known < new => new,
            _ => return,
        };
        let sources = (0..self.len).filter_map(|index| self.get(index));
        let bytes = sources.flat_map(|source| source.to_le_bytes().into_iter().take(new));
        self.bytes = bytes.collect();
        self.width = new;
    }

    pub(super) fn shrink(&mut self) {
        self.bytes.shrink_to_fit();
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn get(&self, index: usize) -> Option<u32> {
        if self.width == 0 {
            return (index < self.len).then_some(self.first);
        }
        let bytes = self.bytes.get(index * self.width..)?.get(..self.width)?;
        let digits = bytes.iter().rev();
        let source = digits.fold(0, |source, byte| source << 8 | u32::from(*byte));
        let none = u32::MAX >> (u32::BITS as usize - 8 * self.width);
        Some(if source == none { u32::MAX } else { source })
    }

    pub(crate) fn width(&self) -> usize {
        self.width
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
#[path = "../../tests/unit/names/source.rs"]
mod tests;
