use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use crate::name::{eq_ignore_case, MAX_LABELS, MAX_NAME_LEN};

pub(crate) const POINTER: u16 = 0xC000;

/// Pointers have 14 bits.
const REACH: usize = 0x4000;

/// Past this one hostile message would hold its table for the worker's lifetime.
const KEPT_SLOTS: usize = 128;

/// Where a message holds each name, by hash; the names themselves are read from the message.
#[derive(Default)]
pub(crate) struct Compression {
    slots: Vec<Slot>,
    used: usize,
    hasher: RandomState,
    unhashed: Option<u16>,
    recent: [u16; 2],
}

#[derive(Clone, Copy, Default)]
struct Slot {
    hash: u32,
    /// As on the wire, so 0 is an empty slot.
    pointer: u16,
}

/// A name's suffixes, the whole name first.
pub(crate) struct Suffixes {
    starts: [u8; MAX_LABELS],
    hashes: [u32; MAX_LABELS],
    count: usize,
}

impl Suffixes {
    pub(crate) fn start(&self, at: usize) -> usize {
        usize::from(self.starts[at])
    }
}

impl Compression {
    pub(crate) fn again(&mut self, name: &[u8], message: &[u8]) -> Option<u16> {
        let written =
            |&pointer: &u16| pointer != 0 && holds(message, usize::from(pointer & !POINTER), name);
        let at = self.recent.iter().position(written)?;
        self.recent[..=at].rotate_right(1);
        Some(self.recent[0])
    }

    pub(crate) fn add_first(&mut self, offset: usize) {
        if offset < REACH {
            self.unhashed = Some(offset as u16);
            self.wrote(POINTER | offset as u16);
        }
    }

    fn wrote(&mut self, pointer: u16) {
        self.recent = [pointer, self.recent[0]];
    }

    pub(crate) fn hash_first(&mut self, message: &[u8]) {
        let Some(offset) = self.unhashed.take().map(usize::from) else {
            return;
        };
        if let Some(name) = uncompressed(message, offset) {
            let suffixes = self.suffixes(name);
            self.index(&suffixes, suffixes.count, offset);
        }
    }

    pub(crate) fn suffixes(&self, name: &[u8]) -> Suffixes {
        let mut lower = [0; MAX_NAME_LEN];
        let lower = &mut lower[..name.len()];
        lower.copy_from_slice(name);
        lower.make_ascii_lowercase();
        let mut suffixes = Suffixes {
            starts: [0; MAX_LABELS],
            hashes: [0; MAX_LABELS],
            count: 0,
        };
        let mut end = 0;
        while lower[end] != 0 {
            suffixes.starts[suffixes.count] = end as u8;
            suffixes.count += 1;
            end += usize::from(lower[end]) + 1;
        }
        let mut hasher = self.hasher.build_hasher();
        for at in (0..suffixes.count).rev() {
            let start = suffixes.start(at);
            hasher.write(&lower[start..end]);
            suffixes.hashes[at] = hasher.finish() as u32;
            end = start;
        }
        suffixes
    }

    /// The longest suffix the message holds, and the pointer to it.
    pub(crate) fn find(
        &self,
        suffixes: &Suffixes,
        name: &[u8],
        message: &[u8],
    ) -> Option<(usize, u16)> {
        (0..suffixes.count).find_map(|at| {
            let name = &name[suffixes.start(at)..];
            let pointer = self.pointer_to(suffixes.hashes[at], name, message)?;
            Some((at, pointer))
        })
    }

    fn pointer_to(&self, hash: u32, name: &[u8], message: &[u8]) -> Option<u16> {
        let mask = self.slots.len().checked_sub(1)?;
        let mut at = hash as usize & mask;
        loop {
            let slot = self.slots[at];
            if slot.pointer == 0 {
                return None;
            }
            let offset = usize::from(slot.pointer & !POINTER);
            if slot.hash == hash && holds(message, offset, name) {
                return Some(slot.pointer);
            }
            at = (at + 1) & mask;
        }
    }

    pub(crate) fn add(&mut self, suffixes: &Suffixes, held: Option<(usize, u16)>, offset: usize) {
        self.index(suffixes, held.map_or(suffixes.count, |(at, _)| at), offset);
        match held {
            Some((0, pointer)) => self.wrote(pointer),
            _ if offset < REACH => self.wrote(POINTER | offset as u16),
            _ => {}
        }
    }

    fn index(&mut self, suffixes: &Suffixes, count: usize, offset: usize) {
        for at in 0..count {
            let offset = offset + suffixes.start(at);
            if offset >= REACH {
                return;
            }
            if self.used * 2 >= self.slots.len() {
                self.grow();
            }
            self.used += 1;
            self.place(Slot {
                hash: suffixes.hashes[at],
                pointer: POINTER | offset as u16,
            });
        }
    }

    fn grow(&mut self) {
        let grown = vec![Slot::default(); (self.slots.len() * 2).max(16)];
        for slot in std::mem::replace(&mut self.slots, grown) {
            if slot.pointer != 0 {
                self.place(slot);
            }
        }
    }

    fn place(&mut self, slot: Slot) {
        let mask = self.slots.len() - 1;
        let mut at = slot.hash as usize & mask;
        while self.slots[at].pointer != 0 {
            at = (at + 1) & mask;
        }
        self.slots[at] = slot;
    }

    pub(crate) fn clear(&mut self) {
        if self.slots.len() > KEPT_SLOTS {
            self.slots = Vec::new();
        } else if self.used != 0 {
            self.slots.fill(Slot::default());
        }
        self.used = 0;
        self.unhashed = None;
        self.recent = [0; 2];
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.used == 0 && self.unhashed.is_none()
    }
}

fn uncompressed(message: &[u8], at: usize) -> Option<&[u8]> {
    let from = message.get(at..)?;
    let from = &from[..from.len().min(MAX_NAME_LEN)];
    let mut end = 0;
    loop {
        let len = *from.get(end)?;
        end += usize::from(len) + 1;
        match len {
            0 => return Some(&from[..end]),
            1..=63 => {}
            _ => return None,
        }
    }
}

/// Following only pointers that lead back ends whatever a caller put in the message.
fn holds(message: &[u8], mut at: usize, mut name: &[u8]) -> bool {
    loop {
        let Some(&len) = message.get(at) else {
            return false;
        };
        if len & 0xC0 != 0 {
            let Some(&low) = message.get(at + 1) else {
                return false;
            };
            let to = usize::from(len & 0x3F) << 8 | usize::from(low);
            if to >= at {
                return false;
            }
            at = to;
            continue;
        }
        let end = usize::from(len) + 1;
        let (Some(label), Some(written)) = (name.get(..end), message.get(at..at + end)) else {
            return false;
        };
        if !eq_ignore_case(label, written) {
            return false;
        }
        if len == 0 {
            return true;
        }
        at += end;
        name = &name[end..];
    }
}

#[cfg(test)]
#[path = "../tests/unit/compression.rs"]
mod tests;
