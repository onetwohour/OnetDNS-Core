//! A realloc may hold the old block and the new one together, so it counts both.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::LocalKey;

use onetdns_proto::heap_block;

use crate::memory::{Budget, Share};

static INSTALLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Blocks from other threads can make it negative.
    static HELD: Cell<isize> = const { Cell::new(0) };
    static IN_BLOCKS: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

// A layout's size never exceeds isize::MAX.
fn hold(bytes: usize) {
    if !INSTALLED.load(Ordering::Relaxed) {
        INSTALLED.store(true, Ordering::Relaxed);
    }
    let held = HELD.get() + bytes as isize;
    HELD.set(held);
    IN_BLOCKS.set(IN_BLOCKS.get() + heap_block(bytes) as isize);
    PEAK.set(PEAK.get().max(held));
    ALLOCATIONS.set(ALLOCATIONS.get() + 1);
}

fn release(bytes: usize) {
    HELD.set(HELD.get() - bytes as isize);
    IN_BLOCKS.set(IN_BLOCKS.get() - heap_block(bytes) as isize);
}

pub struct Counting<A>(pub A);

// SAFETY: only counts; every call goes to the inner allocator unchanged.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Counting<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, passed on.
        let pointer = unsafe { self.0.alloc(layout) };
        if !pointer.is_null() {
            hold(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, passed on.
        let pointer = unsafe { self.0.alloc_zeroed(layout) };
        if !pointer.is_null() {
            hold(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        release(layout.size());
        // SAFETY: the caller's block and layout, passed on.
        unsafe { self.0.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's block, layout and size, passed on.
        let moved = unsafe { self.0.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            hold(new_size);
            release(layout.size());
        }
        moved
    }
}

fn read<T: Copy>(count: &'static LocalKey<Cell<T>>) -> T {
    let installed = INSTALLED.load(Ordering::Relaxed);
    assert!(installed, "this binary has no counting allocator");
    count.get()
}

pub fn held() -> isize {
    read(&HELD)
}

pub fn allocations() -> u64 {
    read(&ALLOCATIONS)
}

pub fn peak<T>(run: impl FnOnce() -> T) -> usize {
    let before = held();
    PEAK.set(before);
    let result = run();
    let peak = PEAK.get() - before;
    drop(result);
    peak as usize
}

pub fn kept<T>(run: impl FnOnce() -> T) -> usize {
    grown(&HELD, run)
}

pub fn kept_blocks<T>(run: impl FnOnce() -> T) -> usize {
    grown(&IN_BLOCKS, run)
}

fn grown<T>(held: &'static LocalKey<Cell<isize>>, run: impl FnOnce() -> T) -> usize {
    let before = read(held);
    let result = run();
    let kept = held.get() - before;
    drop(result);
    usize::try_from(kept).unwrap_or(0)
}

pub fn room(bytes: usize) -> Share {
    let room = Share::new(Arc::new(Budget::firm(bytes)));
    assert!(room.resize(0, bytes));
    room
}
