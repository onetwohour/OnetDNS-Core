mod build;

pub(super) use build::TrieBuilder;

use std::ops::Range;

#[derive(Debug, Default)]
pub(super) struct Trie {
    bytes: Box<[u8]>,
    root: Option<usize>,
    names: usize,
}

const HEADER: usize = size_of::<u16>();
/// A child up to seven bytes back, then a rank and an end in eight.
const RECORD: usize = 7 + size_of::<u64>();
/// A record is read at its longest, so the last block needs as much after it.
const PADDING: usize = RECORD;

/// A name takes more than one byte, so an address space never holds 2^48 names.
const RANK_WIDTHS: [usize; 4] = [0, 1, 2, 6];

const BROKEN: &str = "Invalid name block in compiled filter cache";

#[derive(Clone, Copy)]
pub(super) struct Block<'a> {
    at: usize,
    bytes: &'a [u8],
    header: usize,
}

pub(super) struct Edge<'a> {
    pub(super) text: &'a [u8],
    pub(super) child: Option<usize>,
    before: usize,
}

struct Record {
    back: usize,
    before: usize,
    text: Range<usize>,
}

const LOW: u64 = u64::from_ne_bytes([0x01; 8]);
const HIGH: u64 = u64::from_ne_bytes([0x80; 8]);

#[inline]
fn low(word: u64, width: usize) -> usize {
    (word & ((1 << (8 * width)) - 1)) as usize
}

impl<'a> Block<'a> {
    #[inline]
    fn read(bytes: &'a [u8], at: usize) -> Option<Self> {
        let bytes = bytes.get(at..)?;
        let header = usize::from(u16::from_le_bytes(*bytes.first_chunk::<HEADER>()?));
        Some(Self { at, bytes, header })
    }

    fn header(count: usize, terminal: bool, back: usize, rank: usize, end: usize) -> u16 {
        let rank = RANK_WIDTHS.iter().position(|&width| width == rank);
        let rank = rank.expect("a rank takes one of its widths");
        ((count - 1) | usize::from(terminal) << 8 | back << 9 | rank << 12 | end << 14) as u16
    }

    #[inline]
    fn count(self) -> usize {
        (self.header & 0xff) + 1
    }

    #[inline]
    pub(super) fn terminal(self) -> bool {
        self.header & 0x100 != 0
    }

    #[inline]
    fn widths(self) -> [usize; 3] {
        let rank = RANK_WIDTHS[self.header >> 12 & 3];
        [self.header >> 9 & 7, rank, self.header >> 14]
    }

    #[inline]
    fn labels(self) -> Option<&'a [u8]> {
        self.bytes.get(HEADER..HEADER + self.count())
    }

    #[inline]
    fn find(self, label: u8) -> Option<usize> {
        if self.count() > 8 {
            return self.labels()?.binary_search(&label).ok();
        }
        let (_, labels) = self
            .bytes
            .first_chunk::<{ HEADER + 8 }>()?
            .split_last_chunk()?;
        let differs = u64::from_le_bytes(*labels) ^ (LOW * u64::from(label));
        let equal = differs.wrapping_sub(LOW) & !differs & HIGH;
        let index = equal.trailing_zeros() as usize / 8;
        (index < self.count()).then_some(index)
    }

    #[inline]
    fn record(self, index: usize) -> Option<Record> {
        let [back_width, rank_width, end_width] = self.widths();
        let size = back_width + rank_width + end_width;
        let bytes = self.bytes.get(self.count() + index * size..)?;
        let (&[low_end, high_end], bytes) = bytes.split_first_chunk()?;
        let bytes: &[u8; RECORD] = bytes.first_chunk()?;
        let word = |at: usize| {
            let word = bytes[at..at + 8].try_into();
            u64::from_le_bytes(word.expect("eight bytes"))
        };
        let rest = word(back_width);
        let start = match index {
            0 => 0,
            _ => u32::from_le_bytes([low_end, high_end, 0, 0]) << (8 * end_width) >> 16,
        };
        let texts = HEADER + self.count() * (1 + size);
        Some(Record {
            back: low(word(0), back_width),
            before: low(rest, rank_width) + index + usize::from(self.terminal()),
            text: texts + start as usize..texts + low(rest >> (8 * rank_width), end_width),
        })
    }

    #[inline]
    fn edge(self, index: usize) -> Option<Edge<'a>> {
        let Record { back, before, text } = self.record(index)?;
        Some(Edge {
            text: self.bytes.get(text)?,
            child: match back {
                0 => None,
                _ => Some(self.at.checked_sub(back)?),
            },
            before,
        })
    }

    pub(super) fn edges(self) -> impl DoubleEndedIterator<Item = (u8, Edge<'a>)> {
        let labels = self.labels().unwrap_or_default().iter().enumerate();
        labels.filter_map(move |(index, &label)| Some((label, self.edge(index)?)))
    }

    fn end(self) -> Option<usize> {
        let last = self.record(self.count() - 1)?;
        Some(self.at + last.text.end)
    }
}

#[derive(Clone, Copy)]
struct Walk<'a> {
    trie: &'a Trie,
    block: Option<Block<'a>>,
    rank: usize,
    rest: &'a [u8],
}

impl Walk<'_> {
    #[inline(always)]
    fn step(&mut self) -> Option<()> {
        let block = self.block?;
        let (&label, rest) = self.rest.split_last()?;
        let edge = block.edge(block.find(label)?)?;
        self.rest = rest.strip_suffix(edge.text)?;
        self.block = match edge.child {
            Some(at) => Some(self.trie.block(at)?),
            None => None,
        };
        self.rank += edge.before;
        Some(())
    }

    #[inline]
    fn on_a_name(&self) -> bool {
        self.block.is_none_or(Block::terminal)
    }
}

impl Trie {
    pub(super) fn len(&self) -> usize {
        self.names
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[inline]
    pub(super) fn block(&self, at: usize) -> Option<Block<'_>> {
        Block::read(&self.bytes, at)
    }

    pub(super) fn root(&self) -> Option<Block<'_>> {
        self.block(self.root?)
    }

    #[inline]
    fn walk<'a>(&'a self, name: &'a [u8]) -> Walk<'a> {
        Walk {
            trie: self,
            block: self.root(),
            rank: 0,
            rest: name,
        }
    }

    pub(super) fn find(&self, name: &[u8]) -> Option<usize> {
        let mut walk = self.walk(name);
        while !walk.rest.is_empty() {
            walk.step()?;
        }
        (self.names != 0 && walk.on_a_name()).then_some(walk.rank)
    }

    /// The longest name that ends `name` and that `takes` its rank and where it starts.
    #[inline]
    pub(super) fn find_end(
        &self,
        name: &[u8],
        takes: impl Fn(usize, usize) -> bool,
    ) -> Option<(usize, usize)> {
        let mut walk = self.walk(name);
        let mut found = None;
        while walk.step().is_some() {
            if walk.on_a_name() && takes(walk.rank, walk.rest.len()) {
                found = Some((walk.rank, walk.rest.len()));
            }
        }
        found
    }

    pub(super) fn name(&self, rank: usize) -> Option<Vec<u8>> {
        let mut left = (rank < self.names).then_some(rank)?;
        let mut name = Vec::new();
        let mut block = self.root();
        while let Some(node) = block {
            if node.terminal() && left == 0 {
                break;
            }
            let mut edges = node.edges().rev();
            let (label, edge) = edges.find(|(_, edge)| edge.before <= left)?;
            name.push(label);
            name.extend(edge.text.iter().rev());
            left -= edge.before;
            block = match edge.child {
                Some(at) => Some(self.block(at)?),
                None => None,
            };
        }
        name.reverse();
        Some(name)
    }

    /// Takes blocks only if they are one tree of `names` names, so a walk over all of it ends.
    pub(super) fn checked(bytes: Vec<u8>, names: usize) -> Result<Self, &'static str> {
        let Some(last) = bytes.len().checked_sub(PADDING) else {
            return (bytes.is_empty() && names <= 1)
                .then(|| Self {
                    names,
                    ..Self::default()
                })
                .ok_or(BROKEN);
        };
        let mut subtrees: Vec<(usize, usize)> = Vec::new();
        let mut at = 0;
        while at < last {
            let block = Block::read(&bytes, at).ok_or(BROKEN)?;
            let names = Self::names_below(block, &mut subtrees).ok_or(BROKEN)?;
            subtrees.push((at, names));
            at = block.end().ok_or(BROKEN)?;
        }
        match subtrees[..] {
            [(root, all)] if at == last && all == names => Ok(Self {
                bytes: bytes.into_boxed_slice(),
                root: Some(root),
                names,
            }),
            _ => Err(BROKEN),
        }
    }

    fn names_below(block: Block<'_>, subtrees: &mut Vec<(usize, usize)>) -> Option<usize> {
        let children = block.edges().filter(|(_, edge)| edge.child.is_some());
        let first = subtrees.len().checked_sub(children.count())?;
        let mut taken = subtrees[first..].iter();
        let mut names = usize::from(block.terminal());
        let mut previous = None;
        for (index, &label) in block.labels()?.iter().enumerate() {
            let edge = block.edge(index)?;
            if edge.before != names || previous.is_some_and(|last| last >= label) {
                return None;
            }
            previous = Some(label);
            names += match edge.child {
                None => 1,
                Some(at) => {
                    let &(child, below) = taken.next()?;
                    (child == at).then_some(below)?
                }
            };
        }
        subtrees.truncate(first);
        Some(names)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/names/trie.rs"]
mod tests;
