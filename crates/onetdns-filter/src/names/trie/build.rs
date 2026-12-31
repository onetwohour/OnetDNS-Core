use super::{Block, Trie, PADDING, RANK_WIDTHS};
use crate::names::run::shared;

/// The end of an edge's text takes at most two bytes even in a block of 256 edges.
const MAX_TEXT: usize = 255;

#[derive(Default)]
pub(in crate::names) struct TrieBuilder {
    bytes: Vec<u8>,
    names: usize,
    last: Vec<u8>,
    open: Vec<Node>,
    edges: Vec<OpenEdge>,
    text: Vec<u8>,
}

struct Node {
    depth: usize,
    first_name: usize,
    terminal: bool,
    edges: usize,
    text: usize,
}

struct OpenEdge {
    label: u8,
    child: Option<usize>,
    first_name: usize,
    text_end: usize,
}

struct Subtree {
    block: Option<usize>,
    depth: usize,
    first_name: usize,
}

impl TrieBuilder {
    pub(in crate::names) fn len(&self) -> usize {
        self.names
    }

    pub(in crate::names) fn held(&self) -> usize {
        self.bytes.len()
    }

    pub(in crate::names) fn push(&mut self, name: &[u8]) {
        debug_assert!(self.names == 0 || *self.last < *name);
        let shared = shared(&self.last, name);
        if self.names == 0 {
            self.open(0, 0);
        } else {
            self.close_to(shared);
        }
        self.last.truncate(shared);
        self.last.extend_from_slice(&name[shared..]);
        self.names += 1;
    }

    pub(in crate::names) fn finish(mut self) -> Trie {
        let mut root = None;
        if self.names != 0 {
            self.close_to(0);
            root = self.close().block;
            if root.is_some() {
                self.bytes.extend_from_slice(&[0; PADDING]);
            }
        }
        Trie {
            bytes: self.bytes.into_boxed_slice(),
            root,
            names: self.names,
        }
    }

    fn open(&mut self, depth: usize, first_name: usize) {
        self.open.push(Node {
            depth,
            first_name,
            terminal: false,
            edges: self.edges.len(),
            text: self.text.len(),
        });
    }

    fn deepest(&mut self) -> &mut Node {
        self.open.last_mut().expect("the root stays open")
    }

    fn close_to(&mut self, depth: usize) {
        let mut below = Subtree {
            block: None,
            depth: self.last.len(),
            first_name: self.names - 1,
        };
        while self.deepest().depth > depth {
            self.hang(below);
            below = self.close();
        }
        if self.deepest().depth < depth {
            self.open(depth, below.first_name);
        }
        if below.depth > depth {
            self.hang(below);
        } else {
            self.deepest().terminal = true;
        }
    }

    fn hang(&mut self, mut below: Subtree) {
        let from = self.deepest().depth;
        while below.depth - from > 1 + MAX_TEXT {
            let depth = below.depth - 1 - MAX_TEXT;
            self.open(depth, below.first_name);
            self.edge(depth, below);
            below = self.close();
        }
        self.edge(from, below);
    }

    fn edge(&mut self, from: usize, below: Subtree) {
        self.text
            .extend(self.last[from + 1..below.depth].iter().rev());
        self.edges.push(OpenEdge {
            label: self.last[from],
            child: below.block,
            first_name: below.first_name,
            text_end: self.text.len(),
        });
    }

    fn close(&mut self) -> Subtree {
        let node = self.open.pop().expect("the root closes last");
        let edges = &self.edges[node.edges..];
        let below = |block| Subtree {
            block,
            depth: node.depth,
            first_name: node.first_name,
        };
        if edges.is_empty() {
            return below(None);
        }
        let at = self.bytes.len();
        let back = |edge: &OpenEdge| edge.child.map_or(0, |child| at - child);
        let implied = node.first_name + usize::from(node.terminal);
        let rank = |index: usize| edges[index].first_name - implied - index;
        let end = |edge: &OpenEdge| edge.text_end - node.text;

        let last = edges.len() - 1;
        let back_width = width(edges.iter().map(back).max().unwrap_or(0));
        let rank_width = RANK_WIDTHS.into_iter().find(|&w| w >= width(rank(last)));
        let rank_width = rank_width.expect("fewer names than an address space holds");
        let end_width = width(end(&edges[last]));

        let header = Block::header(
            edges.len(),
            node.terminal,
            back_width,
            rank_width,
            end_width,
        );
        self.bytes.extend_from_slice(&header.to_le_bytes());
        self.bytes.extend(edges.iter().map(|edge| edge.label));
        for (index, edge) in edges.iter().enumerate() {
            for (value, width) in [
                (back(edge), back_width),
                (rank(index), rank_width),
                (end(edge), end_width),
            ] {
                self.bytes
                    .extend_from_slice(&(value as u64).to_le_bytes()[..width]);
            }
        }
        self.bytes.extend_from_slice(&self.text[node.text..]);
        self.edges.truncate(node.edges);
        self.text.truncate(node.text);
        below(Some(at))
    }
}

fn width(value: usize) -> usize {
    (usize::BITS - value.leading_zeros()).div_ceil(8) as usize
}
