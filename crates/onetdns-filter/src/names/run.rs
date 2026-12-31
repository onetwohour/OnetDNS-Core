use crate::engine::KEY_MAX;

/// Linux libraries return a freed block of this size to the system.
const PIECE_BYTES: usize = 128 << 10;

const _: () = assert!(KEY_MAX <= Run::LONGEST_ENTRY);

#[derive(Default)]
pub(crate) struct Run {
    pieces: Vec<Box<[u8]>>,
}

impl Run {
    /// Two bytes hold a length.
    pub(crate) const LONGEST_ENTRY: usize = (1 << 14) - 1;

    pub(super) fn of<'a>(names: impl Iterator<Item = &'a [u8]>) -> Self {
        let mut pieces = Vec::new();
        let mut piece = Vec::new();
        let mut last: &[u8] = &[];
        for name in names {
            let shared = shared(last, name);
            put_length(&mut piece, shared);
            put_length(&mut piece, name.len() - shared);
            piece.extend_from_slice(&name[shared..]);
            if piece.len() >= PIECE_BYTES {
                pieces.push(std::mem::take(&mut piece).into_boxed_slice());
            }
            last = name;
        }
        if !piece.is_empty() {
            pieces.push(piece.into_boxed_slice());
        }
        Self { pieces }
    }

    pub(crate) fn checked(pieces: Vec<Box<[u8]>>) -> Option<Self> {
        let mut last: Option<Vec<u8>> = None;
        for mut rest in pieces.iter().map(|piece| &**piece) {
            if rest.is_empty() {
                return None;
            }
            while !rest.is_empty() {
                let (shared, added) = take_name(&mut rest)?;
                let mut name = match last {
                    Some(last) => (last.get(shared..)? < added).then_some(last)?,
                    None => Vec::new(),
                };
                if shared > name.len() || shared + added.len() > KEY_MAX {
                    return None;
                }
                name.truncate(shared);
                name.extend_from_slice(added);
                last = Some(name);
            }
        }
        Some(Self { pieces })
    }

    pub(crate) fn pieces(&self) -> &[Box<[u8]>] {
        &self.pieces
    }

    pub(crate) fn held(&self) -> usize {
        let text: usize = self.pieces.iter().map(|piece| piece.len()).sum();
        text + self.pieces.capacity() * size_of::<Box<[u8]>>()
    }

    pub(super) fn into_cursor(self) -> Cursor {
        Cursor {
            held: self.held(),
            later: self.pieces.into_iter(),
            piece: Box::default(),
            at: 0,
            name: Vec::new(),
        }
    }
}

pub(super) struct Cursor {
    pub(super) held: usize,
    later: std::vec::IntoIter<Box<[u8]>>,
    piece: Box<[u8]>,
    at: usize,
    pub(super) name: Vec<u8>,
}

impl Cursor {
    pub(super) fn advance(&mut self) -> Option<()> {
        if self.at == self.piece.len() {
            self.held -= self.piece.len();
            self.piece = self.later.next()?;
            self.at = 0;
        }
        let mut rest = &self.piece[self.at..];
        let (shared, added) = take_name(&mut rest)?;
        self.name.truncate(shared);
        self.name.extend_from_slice(added);
        self.at = self.piece.len() - rest.len();
        Some(())
    }
}

pub(crate) fn shared(last: &[u8], name: &[u8]) -> usize {
    let pairs = last.iter().zip(name);
    pairs.take_while(|(last, name)| last == name).count()
}

fn take_name<'a>(rest: &mut &'a [u8]) -> Option<(usize, &'a [u8])> {
    let shared = take_length(rest)?;
    let added = take_length(rest)?;
    let (added, later) = rest.split_at_checked(added)?;
    *rest = later;
    Some((shared, added))
}

fn put_length(run: &mut Vec<u8>, length: usize) {
    debug_assert!(length <= Run::LONGEST_ENTRY);
    if length < 0x80 {
        run.push(length as u8);
    } else {
        run.extend_from_slice(&[length as u8 | 0x80, (length >> 7) as u8]);
    }
}

fn take_length(run: &mut &[u8]) -> Option<usize> {
    let (&low, rest) = run.split_first()?;
    *run = rest;
    if low < 0x80 {
        return Some(usize::from(low));
    }
    let (&high, rest) = run.split_first()?;
    *run = rest;
    Some(usize::from(low & 0x7f) | usize::from(high) << 7)
}

#[cfg(test)]
#[path = "../../tests/unit/names/run.rs"]
mod tests;
