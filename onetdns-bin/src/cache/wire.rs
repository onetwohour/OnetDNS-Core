//! Storage form for the UDP fast path. A cache hit neither parses the query nor rebuilds the
//! response: the stored response bytes go out with only the query ID, the name's case, and the
//! remaining TTLs patched.
//!
//! Usable only when the response does not depend on the request, client, or time; a feature that
//! makes it depend must add itself to the fast-path conditions. The scan accepts only queries whose
//! answer can be reused as is; any room for a different answer sends the query to the normal path.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicU32, Ordering};

use onetdns_core::Uptime;
use onetdns_proto::{Message, RecordType, Writer, EDNS_PADDING};

/// Longest cache key the wire lane handles without allocating. Longer valid queries take the
/// structured path.
const INLINE_KEY_CAPACITY: usize = super::key::INLINE_REQUEST_KEY_CAPACITY;

pub struct ScannedQuery<'a> {
    /// Echoed in the response.
    pub id: [u8; 2],

    /// As received, for echoing the original case.
    pub qname: &'a [u8],
    pub qtype: u16,
    pub rd: bool,
    pub cd: bool,
    pub edns: Option<ScannedEdns>,
    key: KeyBuf,
}

#[derive(Clone, Copy)]
/// From the query's OPT, to decide whether the fast path may take the query. Options or DO mean the
/// response has something to carry, so the structured path must take it.
pub struct ScannedEdns {
    pub udp_payload: u16,
    pub dnssec_ok: bool,
    pub has_options: bool,
}

/// Fixed-size, so building a key does not allocate.
struct KeyBuf {
    bytes: [u8; INLINE_KEY_CAPACITY],
    len: usize,
}

impl KeyBuf {
    fn new() -> Self {
        Self {
            bytes: [0; INLINE_KEY_CAPACITY],
            len: 0,
        }
    }

    #[inline(always)]
    fn push(&mut self, value: u8) {
        debug_assert!(self.len < INLINE_KEY_CAPACITY);
        self.bytes[self.len] = value;
        self.len += 1;
    }

    /// Takes the length as a const so the copy unrolls; a slice length is known only at run time,
    /// and even two bytes would cost a memcpy call.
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

    /// Lowercased.
    pub fn canonical_qname(&self) -> &[u8] {
        &self.key.as_slice()[3..3 + self.qname.len()]
    }
}

/// Builds the key from the query packet without parsing. The name goes into the key lowercased, and
/// the original spelling is kept to echo back; every flag that can change the response goes into
/// the key.
///
/// Rejects anything that leaves room for a different response: several questions, special types,
/// EDNS options with content, trailing bytes. Missing one would give one query another's answer.
///
/// Never accepts a query the structured cache makes no key for; otherwise this path would serve a
/// stored answer to a query the normal path resolves without the cache. Accepting less is fine,
/// since those queries just take the normal path. None when this path cannot answer the query.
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

    // RA and RCODE mean nothing in a query, but the structured key rejects them, so this does too.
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

    // The name is written lowercased straight into the key, without a scratch array; copying
    // through one would zero a 255-byte array and move the name again on every query. The key's
    // prefix (version, semantic flags) is fixed before the name, so the order can change.
    let rd = flags2 & 0x01 != 0;
    let ad = flags3 & 0x20 != 0;
    let cd = flags3 & 0x10 != 0;
    let semantic_flags = (u16::from(rd) << 8) | (u16::from(ad) << 5) | (u16::from(cd) << 4);
    let mut key = KeyBuf::new();
    key.push(1);
    key.push_array(semantic_flags.to_be_bytes());
    let name_start = key.len;
    // After QTYPE and QCLASS come the EDNS tag and, with EDNS, payload, DO, and option count.
    // Reserving that tail and the root label before writing the name keeps the pushes below in
    // bounds in release builds too.
    let key_suffix_len = if arcount == 1 { 11 } else { 5 };

    let mut pos = 12usize;
    loop {
        let len = *packet.get(pos)? as usize;
        if len == 0 {
            if key.len + 1 + key_suffix_len > INLINE_KEY_CAPACITY {
                return None;
            }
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
        if key.len - name_start + len + 2 > 255 {
            return None;
        }
        if key.len + 1 + len + 1 + key_suffix_len > INLINE_KEY_CAPACITY {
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

        // The first byte is the upper 8 bits of RCODE. The parser merges it into the header RCODE,
        // so the structured key rejects it when nonzero.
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
    match edns {
        Some((payload, do_bit, _)) => {
            // Must match the structured cache key byte for byte; otherwise promotion would never
            // find the slot, so queries of that shape would never take this lane and would do the
            // work twice going in and out. Only version 0 passes above, and neither side counts
            // padding as a meaningful option, so the option count is always 0.
            key.push(1);
            key.push_array(payload.to_be_bytes());
            key.push(0);
            key.push(u8::from(do_bit));
            key.push_array(0u16.to_be_bytes());
        }
        None => key.push(0),
    }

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
/// Header of one block holding the response bytes, TTL table, and logged answers together, so a cache
/// entry is one allocation.
struct WireAllocation {
    inserted: Uptime,

    /// Filter and config generation at storage.
    filter_tag: u64,

    refs: AtomicU32,
    /// Length of what follows the header.
    storage_len: u32,

    lifetime_secs: u32,

    wire_len: u16,

    ttl_count: u16,
}

/// Owner of a block. Counted by hand instead of Arc: with no weak owners one counter is enough, and
/// the header and contents share one allocation.
pub(crate) struct WireEntry(NonNull<WireAllocation>);

// SAFETY: Contents never change after construction, and the count is atomic.
unsafe impl Send for WireEntry {}

// SAFETY: Contents never change after construction, and the count is atomic.
unsafe impl Sync for WireEntry {}

impl Clone for WireEntry {
    /// Aborts if the count grows near overflow; wrapping would free a live block and corrupt
    /// memory.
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
    /// Release on each decrement and an Acquire fence on the last, so every other owner's accesses
    /// happen before the free.
    fn drop(&mut self) {
        if self.header().refs.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        fence(Ordering::Acquire);
        let storage_len = self.header().storage_len as usize;
        let layout = wire_allocation_layout(storage_len)
            .expect("The wire cache allocation layout was validated when it was created");

        // SAFETY: The last owner is gone, so nothing else reaches the block, and `layout` is the
        // one it was allocated with.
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

    /// Bytes its block takes.
    pub(crate) fn footprint(&self) -> usize {
        std::mem::size_of::<WireAllocation>() + self.header().storage_len as usize
    }

    fn storage(&self) -> &[u8] {
        let len = self.header().storage_len as usize;

        // SAFETY: `len` bytes follow the header inside the same allocation, zeroed when allocated.
        unsafe { std::slice::from_raw_parts(self.storage_ptr(), len) }
    }

    /// Only with a single owner: changing a shared block would change it under another thread's
    /// read. Asserts the count is 1.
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
        self.header().wire_len as usize + usize::from(self.header().ttl_count) * 8
    }

    /// Where each TTL sits in the response bytes.
    fn ttl_metadata(&self) -> &[u8] {
        &self.storage()[self.header().wire_len as usize..self.ttl_metadata_end()]
    }

    /// The answers field of the query log, as given when stored.
    pub(crate) fn log_answers(&self) -> &[u8] {
        &self.storage()[self.ttl_metadata_end()..]
    }

    pub(crate) fn elapsed_secs(&self, now: Uptime) -> u32 {
        let elapsed = now.saturating_duration_since(self.header().inserted);
        u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX)
    }

    pub(crate) fn is_expired_at(&self, elapsed_secs: u32) -> bool {
        elapsed_secs >= self.header().lifetime_secs
    }

    /// None once expired.
    pub(crate) fn remaining_lifetime(&self, now: Uptime) -> Option<u32> {
        let header = self.header();
        let elapsed = self.elapsed_secs(now);
        let remaining = header.lifetime_secs.saturating_sub(elapsed);
        (remaining > 0).then_some(remaining)
    }

    /// A stored answer from another generation is not used: after a blocklist update, serving the
    /// old generation's allowed answers would delay every new block.
    pub(crate) fn matches_filter(&self, filter_tag: u64) -> bool {
        self.header().filter_tag == filter_tag
    }

    /// Never below 1: a client given 0 does not cache, and its next query comes right back.
    fn age_ttls(&self, elapsed: u32, wire: &mut [u8]) {
        if elapsed == 0 {
            return;
        }
        for pair in self.ttl_metadata().chunks_exact(8) {
            let offset = u32::from_ne_bytes([pair[0], pair[1], pair[2], pair[3]]) as usize;
            let original = u32::from_ne_bytes([pair[4], pair[5], pair[6], pair[7]]);
            let remaining = original.saturating_sub(elapsed).max(1);
            wire[offset..offset + 4].copy_from_slice(&remaining.to_be_bytes());
        }
    }

    pub(crate) fn parse_aged_at(&self, elapsed_secs: u32) -> Option<Message> {
        let mut wire = self.wire().to_vec();
        self.age_ttls(elapsed_secs, &mut wire);
        Message::parse(&wire).ok()
    }

    /// What `emit_at_age` writes.
    pub(crate) fn wire_len(&self) -> usize {
        self.wire().len()
    }

    /// Patches only the query ID, the name's original spelling, and the TTLs. Names are not
    /// recompressed, so the length stays the same.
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
    /// A nonzero floor disables this path.
    min_ttl: u32,
    max_ttl: u32,
}

impl WireEntryFactory {
    pub fn new(min_ttl: u32, max_ttl: u32) -> Self {
        Self { min_ttl, max_ttl }
    }

    /// Records each TTL position and original value in a table, so emitting patches only those
    /// positions without parsing.
    ///
    /// Truncated, error, and zero-TTL responses are not stored. A configured TTL floor disables
    /// this path entirely, since raising TTLs changes the response.
    pub(crate) fn prepare(
        &self,
        response_wire: &[u8],
        filter_tag: u64,
        log_answers: &[u8],
        now: Uptime,
        lifetime_cap: u32,
    ) -> Option<WireEntry> {
        if self.min_ttl != 0 {
            return None;
        }

        if !keepable(response_wire) {
            return None;
        }
        let (mut ttl_offsets, min_ttl) = walk_response(response_wire)?;
        if min_ttl == 0 {
            return None;
        }
        let lifetime = min_ttl.min(self.max_ttl).min(lifetime_cap);
        if lifetime == 0 {
            return None;
        }
        let record_ttl_cap = self.max_ttl.min(lifetime_cap);
        let wire_len = u16::try_from(response_wire.len()).ok()?;
        let ttl_count = u16::try_from(ttl_offsets.len()).ok()?;
        let metadata_len = ttl_offsets.len().checked_mul(8)?;
        let storage_len = response_wire
            .len()
            .checked_add(metadata_len)?
            .checked_add(log_answers.len())?;
        WireEntry::allocate_with(
            storage_len,
            now,
            filter_tag,
            lifetime,
            wire_len,
            ttl_count,
            |storage| {
                storage[..response_wire.len()].copy_from_slice(response_wire);
                let mut metadata_at = response_wire.len();
                for (offset, original) in &mut ttl_offsets {
                    *original = (*original).min(record_ttl_cap);
                    let offset_usize = *offset as usize;
                    storage[offset_usize..offset_usize + 4]
                        .copy_from_slice(&original.to_be_bytes());
                    storage[metadata_at..metadata_at + 4].copy_from_slice(&offset.to_ne_bytes());
                    storage[metadata_at + 4..metadata_at + 8]
                        .copy_from_slice(&original.to_ne_bytes());
                    metadata_at += 8;
                }
                storage[metadata_at..].copy_from_slice(log_answers);
                debug_assert_eq!(metadata_at + log_answers.len(), storage_len);
            },
        )
    }

    /// For fixed configured addresses, whose TTL does not age, so there is no TTL table.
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

/// Whole and NOERROR.
pub(crate) fn keepable(response_wire: &[u8]) -> bool {
    matches!(response_wire, [_, _, high, low, _, _, _, _, _, _, _, _, ..]
        if high & 0x02 == 0 && low & 0x0f == 0)
}

/// The entry lives only as long as its shortest TTL, since no expired record may go out. Returns
/// the TTL positions with their original values, and the shortest TTL; None on malformed input.
fn walk_response(wire: &[u8]) -> Option<(Vec<(u32, u32)>, u32)> {
    let qdcount = u16::from_be_bytes([*wire.get(4)?, *wire.get(5)?]);
    let ancount = u16::from_be_bytes([*wire.get(6)?, *wire.get(7)?]);
    let nscount = u16::from_be_bytes([*wire.get(8)?, *wire.get(9)?]);
    let arcount = u16::from_be_bytes([*wire.get(10)?, *wire.get(11)?]);
    if qdcount != 1 || ancount == 0 {
        return None;
    }

    let mut pos = 12usize;
    pos = skip_name(wire, pos)?;
    pos = pos.checked_add(4)?;

    let records = usize::from(ancount) + usize::from(nscount) + usize::from(arcount);
    let mut ttl_offsets = Vec::with_capacity(records);
    let mut min_ttl = u32::MAX;
    for _ in 0..records {
        pos = skip_name(wire, pos)?;
        let rtype = u16::from_be_bytes([*wire.get(pos)?, *wire.get(pos + 1)?]);
        let ttl_at = pos + 4;
        let ttl = u32::from_be_bytes([
            *wire.get(ttl_at)?,
            *wire.get(ttl_at + 1)?,
            *wire.get(ttl_at + 2)?,
            *wire.get(ttl_at + 3)?,
        ]);
        let rdlen = u16::from_be_bytes([*wire.get(pos + 8)?, *wire.get(pos + 9)?]) as usize;
        pos = pos.checked_add(10)?.checked_add(rdlen)?;
        if pos > wire.len() {
            return None;
        }

        if rtype == RecordType::OPT.0 {
            continue;
        }
        ttl_offsets.push((ttl_at as u32, ttl));
        min_ttl = min_ttl.min(ttl);
    }
    if pos != wire.len() || ttl_offsets.is_empty() {
        return None;
    }
    Some((ttl_offsets, min_ttl))
}

/// Where the first record begins.
pub(crate) fn skip_questions(wire: &[u8]) -> Option<usize> {
    let count = u16::from_be_bytes([*wire.get(4)?, *wire.get(5)?]);
    (0..count).try_fold(12, |pos, _| Some(skip_name(wire, pos)? + 4))
}

pub(crate) struct WireRecord<'a> {
    pub rtype: RecordType,
    pub ttl: u32,
    pub rdata: &'a [u8],
    /// Where the next record begins.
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
