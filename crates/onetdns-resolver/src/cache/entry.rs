//! One block holds an answer as a message, so a hit copies it once and reads nothing else.

use std::alloc::{alloc, handle_alloc_error, Layout};
use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::order::{Digest, Place};
use onetdns_core::{FilterVerdict, Uptime};
use onetdns_proto::walk::{age_ttls, skip_name};
use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::Writer;

use super::key::{KeyRef, FLAG_BITS};
use super::marks::Marks;
use crate::cache::key::TYPE_AND_CLASS_LEN;

#[derive(Clone, Copy, Debug)]
pub(super) enum Kind<'a> {
    Answer,
    Local,
    Ruled(&'a FilterVerdict),
    Failure,
}

pub(super) struct Content<'a> {
    pub(super) kind: Kind<'a>,
    pub(super) key: KeyRef<'a>,
    pub(super) wire: &'a [u8],
    pub(super) ede: &'a [u8],
    pub(super) inserted: Uptime,
    pub(super) lifetime_secs: u32,
    pub(super) marks: Marks,
}

#[repr(C)]
pub(super) struct Head {
    place: UnsafeCell<Place<EntryRef>>,
    vouched: AtomicU64,
    inserted: Uptime,
    digest: Digest,
    marks: Marks,
    id: u32,
    lifetime_secs: u32,
    wire_len: u16,
    options_len: u16,
    ede_len: u16,
    name_len: u8,
    kind_and_flags: u8,
}

/// The body is a `Ruled` entry's verdict, the message, the key's options and the EDE options.
#[repr(C)]
pub(super) struct Entry {
    head: Head,
    body: [MaybeUninit<u8>],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct EntryRef(NonNull<Head>);

const _: () = assert!(align_of::<FilterVerdict>() <= align_of::<Head>());

// SAFETY: its place is reached only under the shard's lock; whatever else changes is atomic.
unsafe impl Send for EntryRef where FilterVerdict: Send + Sync {}

impl Entry {
    pub(super) fn new(content: Content<'_>) -> Option<Box<Self>> {
        let (&flags, asked) = content.key.key().split_first()?;
        let name_len = skip_name(asked, 0)?;
        let options = asked.get(name_len + TYPE_AND_CLASS_LEN..)?;
        let kind = match content.kind {
            Kind::Answer => 0,
            Kind::Local => 1,
            Kind::Ruled(_) => 2,
            Kind::Failure => 3,
        };
        let head = Head {
            place: UnsafeCell::default(),
            vouched: AtomicU64::new(0),
            inserted: content.inserted,
            digest: content.key.hash_value() as Digest,
            marks: content.marks,
            id: 0,
            lifetime_secs: content.lifetime_secs,
            wire_len: content.wire.len().try_into().ok()?,
            options_len: options.len().try_into().ok()?,
            ede_len: content.ede.len().try_into().ok()?,
            name_len: name_len.try_into().ok()?,
            kind_and_flags: kind << FLAG_BITS | flags,
        };
        let body_len = head.body_len();
        let layout = Layout::array::<u8>(body_len)
            .and_then(|body| Layout::new::<Head>().extend(body))
            .ok()?
            .0
            .pad_to_align();
        // SAFETY: the layout is never empty, as it includes the head.
        let block = unsafe { alloc(layout) };
        if block.is_null() {
            handle_alloc_error(layout);
        }
        let entry = ptr::slice_from_raw_parts_mut(block, body_len) as *mut Self;
        // SAFETY: the new block has the layout of this `Entry`, and the parts fill its body.
        unsafe {
            (&raw mut (*entry).head).write(head);
            let mut at = (&raw mut (*entry).body).cast::<u8>();
            if let Kind::Ruled(rule) = content.kind {
                at.cast::<FilterVerdict>().write(rule.clone());
                at = at.add(size_of::<FilterVerdict>());
            }
            for part in [content.wire, options, content.ede] {
                at.copy_from_nonoverlapping(part.as_ptr(), part.len());
                at = at.add(part.len());
            }
            Some(Box::from_raw(entry))
        }
    }

    pub(super) fn kind(&self) -> Kind<'_> {
        match self.head.kind_and_flags >> FLAG_BITS {
            0 => Kind::Answer,
            1 => Kind::Local,
            // SAFETY: `new` starts the body of this kind with its verdict.
            2 => Kind::Ruled(unsafe { &*self.body.as_ptr().cast() }),
            _ => Kind::Failure,
        }
    }

    pub(super) fn is_failure(&self) -> bool {
        matches!(self.kind(), Kind::Failure)
    }

    fn part(&self, from: usize, len: u16) -> &[u8] {
        let from = self.head.verdict_len() + from;
        let part = &self.body[from..from + usize::from(len)];
        // SAFETY: `new` wrote every byte of the body, and none after the verdict changes.
        unsafe { &*(ptr::from_ref(part) as *const [u8]) }
    }

    pub(super) fn wire(&self) -> &[u8] {
        self.part(0, self.head.wire_len)
    }

    fn options(&self) -> &[u8] {
        self.part(self.head.wire_len.into(), self.head.options_len)
    }

    pub(super) fn ede(&self) -> &[u8] {
        let from = usize::from(self.head.wire_len) + usize::from(self.head.options_len);
        self.part(from, self.head.ede_len)
    }

    pub(super) fn is_for(&self, key: &[u8]) -> bool {
        let question = usize::from(self.head.name_len) + TYPE_AND_CLASS_LEN;
        key.len() == 1 + question + usize::from(self.head.options_len)
            && key[0] == self.head.kind_and_flags & ((1 << FLAG_BITS) - 1)
            && key[1..=question] == self.wire()[HEADER_LEN..HEADER_LEN + question]
            && (self.head.options_len == 0 || key[1 + question..] == *self.options())
    }

    pub(super) fn digest(&self) -> Digest {
        self.head.digest
    }

    pub(super) fn id(&self) -> u32 {
        self.head.id
    }

    pub(super) fn set_id(&mut self, id: u32) {
        self.head.id = id;
    }

    pub(super) fn marks(&self) -> &Marks {
        &self.head.marks
    }

    pub(super) fn age(&self, now: Uptime) -> u32 {
        if matches!(self.kind(), Kind::Local) {
            return 0;
        }
        let age = now.saturating_duration_since(self.head.inserted);
        u32::try_from(age.as_secs()).unwrap_or(u32::MAX)
    }

    pub(super) fn lifetime_secs(&self) -> u32 {
        self.head.lifetime_secs
    }

    pub(super) fn is_expired_at(&self, age: u32) -> bool {
        self.secs_left(age, 0) == 0
    }

    pub(super) fn secs_left(&self, age: u32, window: u64) -> u64 {
        let end = u64::from(self.head.lifetime_secs).saturating_add(window);
        end.saturating_sub(age.into())
    }

    pub(super) fn is_vouched(&self, tag: u64) -> bool {
        debug_assert_ne!(tag, 0);
        self.head.vouched.load(Ordering::Relaxed) == tag
    }

    pub(super) fn vouch(&self, tag: u64) {
        if !self.is_vouched(tag) {
            self.head.vouched.store(tag, Ordering::Relaxed);
        }
    }

    pub(super) fn footprint(&self) -> usize {
        let verdict = match self.kind() {
            Kind::Ruled(rule) => rule.heap_bytes(),
            _ => 0,
        };
        size_of_val(self) + verdict
    }

    pub(super) fn copy_to(&self, id: [u8; 2], name: &[u8], age: u32, out: &mut Writer) {
        debug_assert_eq!(name.len(), usize::from(self.head.name_len));
        out.clear();
        out.buf.extend_from_slice(self.wire());
        let (header, rest) = out.buf.split_at_mut(HEADER_LEN);
        header[..id.len()].copy_from_slice(&id);
        let (asked, rest) = rest.split_at_mut(name.len());
        asked.copy_from_slice(name);
        if age > 0 {
            age_ttls(&mut rest[TYPE_AND_CLASS_LEN..], age);
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        if self.head.verdict_len() > 0 {
            let verdict = self.body.as_mut_ptr().cast::<FilterVerdict>();
            // SAFETY: as in `kind`, and nothing reads it after this.
            unsafe { verdict.drop_in_place() };
        }
    }
}

impl Head {
    fn verdict_len(&self) -> usize {
        match self.kind_and_flags >> FLAG_BITS {
            2 => size_of::<FilterVerdict>(),
            _ => 0,
        }
    }

    fn body_len(&self) -> usize {
        let parts = [self.wire_len, self.options_len, self.ede_len].map(usize::from);
        self.verdict_len() + parts.iter().sum::<usize>()
    }
}

impl From<Box<Entry>> for EntryRef {
    fn from(entry: Box<Entry>) -> Self {
        Self(NonNull::from(Box::leak(entry)).cast())
    }
}

impl EntryRef {
    pub(super) fn from_ptr(head: *mut Head) -> Option<Self> {
        NonNull::new(head).map(Self)
    }

    pub(super) fn as_ptr(self) -> *mut Head {
        self.0.as_ptr()
    }

    /// Safety: The entry is allocated.
    unsafe fn whole(self) -> *mut Entry {
        // SAFETY: as the caller promises, and nothing writes the lengths after `Entry::new`.
        let body_len = unsafe { self.0.as_ref() }.body_len();
        ptr::slice_from_raw_parts_mut(self.as_ptr().cast::<u8>(), body_len) as *mut Entry
    }

    /// Safety: The entry stays allocated while the result is used.
    pub(super) unsafe fn get<'a>(self) -> &'a Entry {
        // SAFETY: as the caller promises.
        unsafe { &*self.whole() }
    }

    /// Safety: The entry is allocated, and the caller holds its shard's lock or is alone with it.
    pub(super) unsafe fn place<'a>(self) -> &'a mut Place<Self> {
        // SAFETY: as the caller promises, no other reference to the place exists.
        unsafe { &mut *self.0.as_ref().place.get() }
    }

    /// Safety: Nothing reaches the entry any more.
    pub(super) unsafe fn into_box(self) -> Box<Entry> {
        // SAFETY: `Entry::new` allocated it with the layout of the box.
        unsafe { Box::from_raw(self.whole()) }
    }
}

#[cfg(any(test, feature = "testing"))]
#[path = "../../tests/unit/cache/entry/testing.rs"]
mod testing;
#[cfg(test)]
#[path = "../../tests/unit/cache/entry.rs"]
mod tests;
