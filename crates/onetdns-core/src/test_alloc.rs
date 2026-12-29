//! A global allocator for tests that hold code to a memory bound. It counts the heap each thread
//! holds and the most it held at once, so tests running beside one another do not disturb each
//! other's counts; a block counts on the thread that frees it. A realloc may move the block,
//! holding the old one and the new one together for a moment, so it counts both.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// What this thread allocated less what it freed, which blocks from other threads can make
    /// negative.
    static HELD: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

// A layout's size never exceeds isize::MAX.
fn hold(bytes: usize) {
    let held = HELD.get() + bytes as isize;
    HELD.set(held);
    PEAK.set(PEAK.get().max(held));
}

fn release(bytes: usize) {
    HELD.set(HELD.get() - bytes as isize);
}

/// The test binary's `#[global_allocator]`.
pub struct Counting;

// SAFETY: only counts; every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, passed on.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            hold(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, passed on.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            hold(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        release(layout.size());
        // SAFETY: the caller's block and layout, passed on.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's block, layout and size, passed on.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            hold(new_size);
            release(layout.size());
        }
        moved
    }
}

/// The most `run` held at once on this thread beyond what it held before, what it returns
/// included.
pub fn peak<T>(run: impl FnOnce() -> T) -> usize {
    let before = HELD.get();
    PEAK.set(before);
    let result = run();
    let peak = PEAK.get() - before;
    drop(result);
    peak as usize
}

/// What `run` leaves held on this thread beyond what it held before, which is what it returns.
pub fn kept<T>(run: impl FnOnce() -> T) -> usize {
    let before = HELD.get();
    let result = run();
    let kept = HELD.get() - before;
    drop(result);
    usize::try_from(kept).unwrap_or(0)
}
