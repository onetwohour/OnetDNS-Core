//! A feature that makes a response depend on more must close the wire lane.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicU32, Ordering};

use onetdns_core::Uptime;
use onetdns_proto::{Message, RecordType, Writer, EDNS_PADDING};

use super::key::{key_flags, INLINE_REQUEST_KEY_CAPACITY as INLINE_KEY_CAPACITY};

const QTYPE_AND_QCLASS: usize = 4;
const TTL_OFFSET_LEN: usize = 2;

pub struct ScannedQuery<'a> {
    pub id: [u8; 2],

    pub qname: &'a [u8],
    pub qtype: u16,
    pub rd: bool,
    pub cd: bool,
    pub edns: Option<ScannedEdns>,
    key: KeyBuf,
}

#[derive(Clone, Copy)]
/// Options or DO mean the structured path must take the query.
pub struct ScannedEdns {
    pub udp_payload: u16,
    pub dnssec_ok: bool,
    pub has_options: bool,
}

struct KeyBuf {
    bytes: [u8; INLINE_KEY_CAPACITY],
    len: usize,
}

impl KeyBuf {
    fn after_flags() -> Self {
        Self {
            bytes: [0; INLINE_KEY_CAPACITY],
            len: 1,
        }
    }

    #[inline(always)]
    fn push(&mut self, value: u8) {
        debug_assert!(self.len < INLINE_KEY_CAPACITY);
        self.bytes[self.len] = value;
        self.len += 1;
    }

    /// A const length lets the copy unroll; a slice would cost a memcpy call.
    #[inline(always)]
    fn push_array<const N: usize>(&mut self, value: [u8; N]) {
        let end = self.len + N;
        debug_assert!(end <= INLINE_KEY_CAPACITY);
        self.bytes[self.len..end].copy_from_slice(&value);
        self.len = end;
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl ScannedQuery<'_> {
    pub fn key(&self) -> &[u8] {
        self.key.as_slice()
    }

    pub fn canonical_qname(&self) -> &[u8] {
        &self.key.as_slice()[1..1 + self.qname.len()]
    }
}

/// Must reject every query the structured cache makes no key for.
#[expect(clippy::too_many_lines)]
pub fn scan_query(packet: &[u8]) -> Option<ScannedQuery<'_>> {
    #[cfg(test)]
    super::testing::SCANS.with(|scans| scans.set(scans.get() + 1));
    if packet.len() < 12 + 1 + 4 {
        return None;
    }
    let flags2 = packet[2];
    let flags3 = packet[3];

    if flags2 & 0x80 != 0 || (flags2 >> 3) & 0x0F != 0 || flags2 & 0x06 != 0 {
        return None;
    }

    // Meaningless in a query, but the structured key rejects them.
    if flags3 & 0x80 != 0 || flags3 & 0x40 != 0 || flags3 & 0x0F != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);
    if qdcount != 1 || ancount != 0 || nscount != 0 || arcount > 1 {
        return None;
    }

    // Straight into the key: a scratch array would move the name twice.
    let rd = flags2 & 0x01 != 0;
    let ad = flags3 & 0x20 != 0;
    let cd = flags3 & 0x10 != 0;
    let mut key = KeyBuf::after_flags();

    let mut pos = 12usize;
    loop {
        let len = *packet.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            key.push(0);
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        let start = pos + 1;
        let end = start.checked_add(len)?;
        let label = packet.get(start..end)?;
        if key.len + 1 + len + 1 + QTYPE_AND_QCLASS > INLINE_KEY_CAPACITY {
            return None;
        }
        key.push(len as u8);
        for &byte in label {
            key.push(byte.to_ascii_lowercase());
        }
        pos = end;
    }
    let qname_end = pos;
    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*packet.get(pos + 2)?, *packet.get(pos + 3)?]);
    pos += 4;

    if qclass != 1 || matches!(qtype, 0 | 41 | 250 | 251 | 252 | 253 | 254 | 255) {
        return None;
    }

    let mut edns: Option<(u16, bool, bool)> = None;
    if arcount == 1 {
        if *packet.get(pos)? != 0 {
            return None;
        }
        let rtype = u16::from_be_bytes([*packet.get(pos + 1)?, *packet.get(pos + 2)?]);
        if rtype != RecordType::OPT.0 {
            return None;
        }
        let udp_payload = u16::from_be_bytes([*packet.get(pos + 3)?, *packet.get(pos + 4)?]);
        let ext = packet.get(pos + 5..pos + 9)?;

        // The parser merges the first byte into RCODE, which the structured key rejects.
        if ext[0] != 0 || ext[1] != 0 {
            return None;
        }
        let do_bit = ext[2] & 0x80 != 0;
        let rdlen = u16::from_be_bytes([*packet.get(pos + 9)?, *packet.get(pos + 10)?]) as usize;
        let rdata_start = pos + 11;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        let rdata = packet.get(rdata_start..rdata_end)?;

        let mut opt_pos = 0usize;
        let mut has_options = false;
        while opt_pos < rdata.len() {
            let header = rdata.get(opt_pos..opt_pos + 4)?;
            let code = u16::from_be_bytes([header[0], header[1]]);
            let len = u16::from_be_bytes([header[2], header[3]]) as usize;
            opt_pos = opt_pos.checked_add(4)?.checked_add(len)?;
            if opt_pos > rdata.len() {
                return None;
            }
            if code != EDNS_PADDING {
                return None;
            }
            has_options = true;
        }
        pos = rdata_end;
        edns = Some((udp_payload, do_bit, has_options));
    }
    if pos != packet.len() {
        return None;
    }

    key.push_array(qtype.to_be_bytes());
    key.push_array(qclass.to_be_bytes());
    key.bytes[0] = key_flags(rd, ad, cd, edns.map(|(_, do_bit, _)| do_bit));

    Some(ScannedQuery {
        id: [packet[0], packet[1]],
        qname: &packet[12..qname_end],
        qtype,
        rd,
        cd,
        edns: edns.map(|(udp_payload, dnssec_ok, has_options)| ScannedEdns {
            udp_payload,
            dnssec_ok,
            has_options,
        }),
        key,
    })
}

#[repr(C)]
/// Followed in the same block by the response bytes, where its TTLs are, and logged answers.
struct WireAllocation {
    inserted: Uptime,

    filter_tag: u64,

    refs: AtomicU32,
    storage_len: u32,

    lifetime_secs: u32,

    wire_len: u16,

    ttl_count: u16,
}

/// Counted by hand: an Arc would add a weak count nothing uses.
pub(crate) struct WireEntry(NonNull<WireAllocation>);

// SAFETY: Contents never change after construction, and the count is atomic.
unsafe impl Send for WireEntry {}

// SAFETY: Contents never change after construction, and the count is atomic.
unsafe impl Sync for WireEntry {}

impl Clone for WireEntry {
    /// Aborts near overflow, as wrapping would free a live block.
    fn clone(&self) -> Self {
        const MAX_REFCOUNT: u32 = i32::MAX as u32;
        let previous = self.header().refs.fetch_add(1, Ordering::Relaxed);
        if previous > MAX_REFCOUNT {
            std::process::abort();
        }
        Self(self.0)
    }
}

impl Drop for WireEntry {
    /// Release on each and Acquire on the last, so all other accesses happen before the free.
    fn drop(&mut self) {
        if self.header().refs.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        fence(Ordering::Acquire);
        let storage_len = self.header().storage_len as usize;
        let layout = wire_allocation_layout(storage_len)
            .expect("The wire cache allocation layout was validated when it was created");

        // SAFETY: the last owner is gone, and `layout` is the one it was allocated with.
        unsafe {
            std::ptr::drop_in_place(self.0.as_ptr());
            dealloc(self.0.as_ptr().cast(), layout);
        }
    }
}

impl WireEntry {
    fn allocate_with(
        storage_len: usize,
        inserted: Uptime,
        filter_tag: u64,
        lifetime_secs: u32,
        wire_len: u16,
        ttl_count: u16,
        fill: impl FnOnce(&mut [u8]),
    ) -> Option<Self> {
        let storage_len_u32 = u32::try_from(storage_len).ok()?;
        let layout = wire_allocation_layout(storage_len)?;

        // SAFETY: `layout` is never zero-sized, since it includes the header.
        let raw = unsafe { alloc_zeroed(layout) };
        let Some(pointer) = NonNull::new(raw.cast::<WireAllocation>()) else {
            handle_alloc_error(layout);
        };

        // SAFETY: `pointer` is a fresh allocation sized and aligned for the header.
        unsafe {
            pointer.as_ptr().write(WireAllocation {
                inserted,
                filter_tag,
                refs: AtomicU32::new(1),
                storage_len: storage_len_u32,
                lifetime_secs,
                wire_len,
                ttl_count,
            });
        }
        let mut entry = Self(pointer);
        fill(entry.storage_mut_unique());
        Some(entry)
    }

    fn header(&self) -> &WireAllocation {
        // SAFETY: The block stays allocated while any owner, `self` included, lives.
        unsafe { self.0.as_ref() }
    }

    pub(crate) fn footprint(&self) -> usize {
        std::mem::size_of::<WireAllocation>() + self.header().storage_len as usize
    }

    fn storage(&self) -> &[u8] {
        let len = self.header().storage_len as usize;

        // SAFETY: `len` bytes follow the header inside the same allocation, zeroed when allocated.
        unsafe { std::slice::from_raw_parts(self.storage_ptr(), len) }
    }

    /// Another thread may be reading a shared block.
    fn storage_mut_unique(&mut self) -> &mut [u8] {
        assert_eq!(
            self.header().refs.load(Ordering::Acquire),
            1,
            "A shared wire cache allocation cannot be modified"
        );
        let len = self.header().storage_len as usize;

        // SAFETY: As in `storage`; the count of 1 checked above makes this borrow unique.
        unsafe { std::slice::from_raw_parts_mut(self.storage_ptr(), len) }
    }

    fn storage_ptr(&self) -> *mut u8 {
        // SAFETY: The storage starts right after the header, inside the same allocation.
        unsafe {
            self.0
                .as_ptr()
                .cast::<u8>()
                .add(std::mem::size_of::<WireAllocation>())
        }
    }

    pub(crate) fn ptr_eq(left: &Self, right: &Self) -> bool {
        left.0 == right.0
    }

    fn wire(&self) -> &[u8] {
        &self.storage()[..self.header().wire_len as usize]
    }

    fn ttl_metadata_end(&self) -> usize {
        self.header().wire_len as usize + usize::from(self.header().ttl_count) * TTL_OFFSET_LEN
    }

    fn ttl_offsets(&self) -> &[[u8; TTL_OFFSET_LEN]] {
        let offsets = &self.storage()[self.header().wire_len as usize..self.ttl_metadata_end()];
        offsets.as_chunks().0
    }

    pub(crate) fn log_answers(&self) -> &[u8] {
        &self.storage()[self.ttl_metadata_end()..]
    }

    pub(crate) fn elapsed_secs(&self, now: Uptime) -> u32 {
        let elapsed = now.saturating_duration_since(self.header().inserted);
        u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX)
    }

    pub(crate) fn lifetime_secs(&self) -> u32 {
        self.header().lifetime_secs
    }

    pub(crate) fn matches_filter(&self, filter_tag: u64) -> bool {
        self.header().filter_tag == filter_tag
    }

    fn age_ttls(&self, elapsed: u32, wire: &mut [u8]) {
        if elapsed == 0 {
            return;
        }
        for offset in self.ttl_offsets() {
            let from = usize::from(u16::from_ne_bytes(*offset));
            if let Some(ttl) = wire[from..].first_chunk_mut() {
                let remaining = u32::from_be_bytes(*ttl).saturating_sub(elapsed);
                *ttl = remaining.to_be_bytes();
            }
        }
    }

    pub(crate) fn parse_aged_at(&self, elapsed_secs: u32) -> Option<Message> {
        let mut wire = self.wire().to_vec();
        self.age_ttls(elapsed_secs, &mut wire);
        Message::parse(&wire).ok()
    }

    pub(crate) fn wire_len(&self) -> usize {
        self.wire().len()
    }

    pub(crate) fn emit_at_age(
        &self,
        query: &ScannedQuery<'_>,
        elapsed_secs: u32,
        out: &mut Writer,
    ) {
        out.clear();
        out.buf.extend_from_slice(self.wire());
        out.buf[0] = query.id[0];
        out.buf[1] = query.id[1];

        let qname_len = query.qname.len();
        debug_assert_eq!(
            skip_name(self.wire(), 12).map(|end| end - 12),
            Some(qname_len)
        );
        out.buf[12..12 + qname_len].copy_from_slice(query.qname);
        self.age_ttls(elapsed_secs, &mut out.buf);
    }
}

fn wire_allocation_layout(storage_len: usize) -> Option<Layout> {
    let size = std::mem::size_of::<WireAllocation>().checked_add(storage_len)?;
    Layout::from_size_align(size, std::mem::align_of::<WireAllocation>()).ok()
}

#[derive(Clone, Copy)]
pub struct WireEntryFactory {
    min_ttl: u32,
    max_ttl: u32,
}

impl WireEntryFactory {
    pub fn new(min_ttl: u32, max_ttl: u32) -> Self {
        Self { min_ttl, max_ttl }
    }

    /// None when a TTL floor is configured, since raising TTLs changes the response.
    pub(crate) fn prepare(
        &self,
        response_wire: &[u8],
        filter_tag: u64,
        log_answers: &[u8],
        now: Uptime,
        lifetime_cap: u32,
    ) -> Option<WireEntry> {
        if self.min_ttl != 0 || !keepable(response_wire) {
            return None;
        }
        let ttl_cap = self.max_ttl.min(lifetime_cap);
        let (mut ttl_count, mut lifetime) = (0u16, ttl_cap);
        for_each_ttl(response_wire, |_, ttl| {
            ttl_count += 1;
            lifetime = lifetime.min(ttl);
        })?;
        if ttl_count == 0 || lifetime == 0 {
            return None;
        }
        let wire_len = u16::try_from(response_wire.len()).ok()?;
        let offsets_len = usize::from(ttl_count) * TTL_OFFSET_LEN;
        let storage_len = response_wire.len() + offsets_len + log_answers.len();
        WireEntry::allocate_with(
            storage_len,
            now,
            filter_tag,
            lifetime,
            wire_len,
            ttl_count,
            |storage| {
                let (wire, rest) = storage.split_at_mut(response_wire.len());
                let (offsets, log) = rest.split_at_mut(offsets_len);
                wire.copy_from_slice(response_wire);
                log.copy_from_slice(log_answers);
                let mut offsets = offsets.as_chunks_mut().0.iter_mut();
                let written = for_each_ttl(response_wire, |at, ttl| {
                    wire[at..at + 4].copy_from_slice(&ttl.min(ttl_cap).to_be_bytes());
                    if let Some(offset) = offsets.next() {
                        *offset = (at as u16).to_ne_bytes();
                    }
                });
                debug_assert!(written.is_some() && offsets.next().is_none());
            },
        )
    }

    pub(crate) fn prepare_fixed(
        &self,
        response_wire: &[u8],
        filter_tag: u64,
        log_answers: &[u8],
        now: Uptime,
    ) -> Option<WireEntry> {
        if !keepable(response_wire) || u16::from_be_bytes([response_wire[4], response_wire[5]]) != 1
        {
            return None;
        }
        let question_end = skip_name(response_wire, 12)?.checked_add(4)?;
        if question_end > response_wire.len() {
            return None;
        }
        let wire_len = u16::try_from(response_wire.len()).ok()?;
        let storage_len = response_wire.len().checked_add(log_answers.len())?;
        WireEntry::allocate_with(
            storage_len,
            now,
            filter_tag,
            u32::MAX,
            wire_len,
            0,
            |storage| {
                storage[..response_wire.len()].copy_from_slice(response_wire);
                storage[response_wire.len()..].copy_from_slice(log_answers);
            },
        )
    }
}

pub(crate) fn keepable(response_wire: &[u8]) -> bool {
    matches!(response_wire, [_, _, high, low, _, _, _, _, _, _, _, _, ..]
        if high & 0x02 == 0 && low & 0x0f == 0)
}

fn for_each_ttl(wire: &[u8], mut each: impl FnMut(usize, u32)) -> Option<()> {
    let count = |at: usize| Some(u16::from_be_bytes([*wire.get(at)?, *wire.get(at + 1)?]));
    if count(4)? != 1 || count(6)? == 0 {
        return None;
    }
    let records = usize::from(count(6)?) + usize::from(count(8)?) + usize::from(count(10)?);
    let mut pos = skip_name(wire, 12)?.checked_add(4)?;
    for _ in 0..records {
        let record = record_at(wire, pos)?;
        if record.rtype != RecordType::OPT {
            each(record.end - record.rdata.len() - 6, record.ttl);
        }
        pos = record.end;
    }
    Some(())
}

pub(crate) fn skip_questions(wire: &[u8]) -> Option<usize> {
    let count = u16::from_be_bytes([*wire.get(4)?, *wire.get(5)?]);
    (0..count).try_fold(12, |pos, _| Some(skip_name(wire, pos)? + 4))
}

pub(crate) struct WireRecord<'a> {
    pub rtype: RecordType,
    pub ttl: u32,
    pub rdata: &'a [u8],
    pub end: usize,
}

pub(crate) fn record_at(wire: &[u8], pos: usize) -> Option<WireRecord<'_>> {
    let (fixed, rest) = wire.get(skip_name(wire, pos)?..)?.split_first_chunk()?;
    let [t0, t1, _, _, ttl @ .., l0, l1]: [u8; 10] = *fixed;
    let rdata = rest.get(..usize::from(u16::from_be_bytes([l0, l1])))?;
    Some(WireRecord {
        rtype: RecordType(u16::from_be_bytes([t0, t1])),
        ttl: u32::from_be_bytes(ttl),
        rdata,
        end: wire.len() - rest.len() + rdata.len(),
    })
}

/// Stops after a compression pointer.
pub(crate) fn skip_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *wire.get(pos)? as usize;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    return Some(pos + 1);
                }
                pos = pos.checked_add(1)?.checked_add(len)?;
            }
            0xC0 => {
                wire.get(pos + 1)?;
                return Some(pos + 2);
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/wire.rs"]
mod tests;
