//! The global allocator of the test build. It counts the allocations of each thread, so a test can
//! read how many one call made on its own thread while other tests run.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;

#[cfg(all(target_os = "linux", target_env = "musl"))]
type Inner = onetdns_core::talloc::ThreadCachedSystem;
#[cfg(not(all(target_os = "linux", target_env = "musl")))]
type Inner = std::alloc::System;

/// The allocator the release build uses, with a count in front.
struct Counting(Inner);

#[global_allocator]
static ALLOCATOR: Counting = Counting(Inner {});

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

fn count() {
    // A constant initializer and no destructor: the slot never allocates and is always there.
    let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
}

// SAFETY: every call goes to the inner allocator with the same arguments; counting only writes a
// thread-local integer.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        unsafe { self.0.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { self.0.dealloc(ptr, layout) }
    }
}

/// Allocations and reallocations this thread has asked for.
pub(crate) fn on_this_thread() -> u64 {
    ALLOCATIONS.with(Cell::get)
}
