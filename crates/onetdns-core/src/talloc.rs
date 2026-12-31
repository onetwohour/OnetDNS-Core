//! A block is freed with its class's layout, or the behavior is undefined.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_ALIGN: usize = crate::ALLOC_MAX_ALIGN;

const CLASSES: [usize; 12] = crate::ALLOC_SIZE_CLASSES;

/// A thread can pin the sum of class size times this.
const SLOT_CAPS: [u8; 12] = [32, 32, 32, 32, 24, 24, 16, 16, 8, 8, 8, 4];

const MAX_SLOTS: usize = 32;

fn class_of(size: usize) -> Option<usize> {
    if size == 0 {
        return None;
    }
    CLASSES.iter().position(|&c| size <= c)
}

fn class_layout(class: usize) -> Layout {
    // SAFETY: every CLASSES entry is a nonzero multiple of MAX_ALIGN; class_boundaries pins this.
    unsafe { Layout::from_size_align_unchecked(CLASSES[class], MAX_ALIGN) }
}

fn cacheable(layout: Layout) -> Option<usize> {
    if layout.align() > MAX_ALIGN {
        return None;
    }
    class_of(layout.size())
}

/// Only the first `counts[c]` entries of `slots[c]` are valid.
struct ThreadCache {
    slots: [[*mut u8; MAX_SLOTS]; CLASSES.len()],
    counts: [u8; CLASSES.len()],
}

impl ThreadCache {
    const fn new() -> Self {
        Self {
            slots: [[std::ptr::null_mut(); MAX_SLOTS]; CLASSES.len()],
            counts: [0; CLASSES.len()],
        }
    }

    fn pop(&mut self, class: usize) -> Option<*mut u8> {
        let n = self.counts[class];
        if n == 0 {
            return None;
        }
        self.counts[class] = n - 1;
        Some(self.slots[class][usize::from(n) - 1])
    }

    fn push(&mut self, class: usize, ptr: *mut u8) -> bool {
        let n = self.counts[class];
        if n >= SLOT_CAPS[class] {
            return false;
        }
        self.slots[class][usize::from(n)] = ptr;
        self.counts[class] = n + 1;
        true
    }

    fn flush(&mut self) {
        for class in 0..CLASSES.len() {
            for i in 0..usize::from(self.counts[class]) {
                // SAFETY: each cached block is live with this layout, and counts is reset below.
                unsafe { System.dealloc(self.slots[class][i], class_layout(class)) };
            }
            self.counts[class] = 0;
        }
    }
}

/// 0 uninitialized, 1 initializing, 2 ready, 3 failed for good.
static KEY_STATE: AtomicUsize = AtomicUsize::new(0);

/// Valid only when KEY_STATE is 2.
static KEY: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn flush_cache(p: *mut libc::c_void) {
    let cache = p.cast::<ThreadCache>();
    if cache.is_null() {
        return;
    }
    // SAFETY: p is null or the ThreadCache stored under this module's key.
    unsafe {
        (*cache).flush();
        System.dealloc(cache.cast::<u8>(), Layout::new::<ThreadCache>());
    }
}

/// None while another thread initializes: waiting here would put a lock in this path.
fn cache_key() -> Option<libc::pthread_key_t> {
    match KEY_STATE.load(Ordering::Acquire) {
        2 => Some(KEY.load(Ordering::Relaxed) as libc::pthread_key_t),
        0 => {
            if KEY_STATE
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let mut key: libc::pthread_key_t = 0;
                if unsafe { libc::pthread_key_create(&mut key, Some(flush_cache)) } == 0 {
                    KEY.store(key as usize, Ordering::Relaxed);
                    KEY_STATE.store(2, Ordering::Release);
                    return Some(key);
                }
                KEY_STATE.store(3, Ordering::Release);
            }
            None
        }
        _ => None,
    }
}

/// `thread_local!` may allocate when it initializes, which would recurse.
fn cache_ptr() -> *mut ThreadCache {
    let Some(key) = cache_key() else {
        return std::ptr::null_mut();
    };
    // SAFETY: allocated with ThreadCache's layout, written before use, freed if storing fails.
    unsafe {
        let existing = libc::pthread_getspecific(key).cast::<ThreadCache>();
        if !existing.is_null() {
            return existing;
        }
        let block = System
            .alloc(Layout::new::<ThreadCache>())
            .cast::<ThreadCache>();
        if block.is_null() {
            return std::ptr::null_mut();
        }
        block.write(ThreadCache::new());
        if libc::pthread_setspecific(key, block.cast::<libc::c_void>()) != 0 {
            System.dealloc(block.cast::<u8>(), Layout::new::<ThreadCache>());
            return std::ptr::null_mut();
        }
        block
    }
}

fn cache_pop(class: usize) -> Option<*mut u8> {
    let cache = cache_ptr();
    if cache.is_null() {
        return None;
    }
    // SAFETY: the cache from cache_ptr belongs to this thread alone.
    unsafe { (*cache).pop(class) }
}

fn cache_push(class: usize, ptr: *mut u8) -> bool {
    let cache = cache_ptr();
    if cache.is_null() {
        return false;
    }
    // SAFETY: the cache from cache_ptr belongs to this thread alone.
    unsafe { (*cache).push(class, ptr) }
}

pub struct ThreadCachedSystem;

// SAFETY: a cached block covers its class's size and alignment and is freed with that layout.
unsafe impl GlobalAlloc for ThreadCachedSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Some(class) = cacheable(layout) {
            if let Some(ptr) = cache_pop(class) {
                return ptr;
            }
            return unsafe { System.alloc(class_layout(class)) };
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(class) = cacheable(layout) {
            if cache_push(class, ptr) {
                return;
            }
            // SAFETY: alloc used class_layout for cacheable blocks, not the caller's layout.
            return unsafe { System.dealloc(ptr, class_layout(class)) };
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    /// The block already has the room of its class.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return std::ptr::null_mut();
        };
        match (cacheable(layout), cacheable(new_layout)) {
            (Some(old), Some(new)) if old == new => ptr,

            (None, None) => unsafe { System.realloc(ptr, layout, new_size) },

            _ => {
                let new_ptr = unsafe { self.alloc(new_layout) };
                if !new_ptr.is_null() {
                    // SAFETY: new_ptr is a fresh block, and both hold the smaller size.
                    unsafe {
                        std::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                        self.dealloc(ptr, layout);
                    }
                }
                new_ptr
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/talloc.rs"]
mod tests;
