use super::*;

const A: ThreadCachedSystem = ThreadCachedSystem;

#[test]
fn class_boundaries() {
    assert_eq!(class_of(0), None);
    assert_eq!(class_of(1), Some(0));
    assert_eq!(class_of(16), Some(0));
    assert_eq!(class_of(17), Some(1));
    assert_eq!(class_of(2048), Some(CLASSES.len() - 1));
    assert_eq!(class_of(2049), None);
    for (i, &c) in CLASSES.iter().enumerate() {
        assert_eq!(class_of(c), Some(i), "정확히 클래스 크기");
        assert_eq!(c % MAX_ALIGN, 0, "클래스는 16의 배수");
    }
}

#[test]
fn roundtrip_reuses_cached_block_and_preserves_writes() {
    let layout = Layout::from_size_align(100, 8).unwrap();
    unsafe {
        let p1 = A.alloc(layout);
        assert!(!p1.is_null());
        std::ptr::write_bytes(p1, 0xA5, 100);
        A.dealloc(p1, layout);

        let p2 = A.alloc(Layout::from_size_align(128, 8).unwrap());
        assert_eq!(p1, p2, "클래스(128) 캐시 재사용");
        std::ptr::write_bytes(p2, 0x5A, 128);
        assert_eq!(*p2.add(127), 0x5A);
        A.dealloc(p2, Layout::from_size_align(128, 8).unwrap());
    }
}

#[test]
fn oversized_and_overaligned_pass_through() {
    unsafe {
        let big = Layout::from_size_align(4096, 8).unwrap();
        let p = A.alloc(big);
        assert!(!p.is_null());
        std::ptr::write_bytes(p, 1, 4096);
        A.dealloc(p, big);

        let aligned = Layout::from_size_align(64, 64).unwrap();
        let p = A.alloc(aligned);
        assert!(!p.is_null());
        assert_eq!(p as usize % 64, 0);
        A.dealloc(p, aligned);
    }
}

#[test]
/// Leftover contents would leak another request's data.
fn alloc_zeroed_after_dirty_reuse_is_zero() {
    let layout = Layout::from_size_align(64, 8).unwrap();
    unsafe {
        let p = A.alloc(layout);
        std::ptr::write_bytes(p, 0xFF, 64);
        A.dealloc(p, layout);
        let z = A.alloc_zeroed(layout);
        for i in 0..64 {
            assert_eq!(*z.add(i), 0, "재사용 블록도 0으로 초기화");
        }
        A.dealloc(z, layout);
    }
}

#[test]
fn realloc_within_class_is_in_place_and_across_class_copies() {
    let layout = Layout::from_size_align(70, 8).unwrap();
    unsafe {
        let p = A.alloc(layout);
        for i in 0..70u8 {
            *p.add(usize::from(i)) = i;
        }

        let q = A.realloc(p, layout, 90);
        assert_eq!(p, q);

        let r = A.realloc(q, Layout::from_size_align(90, 8).unwrap(), 300);
        assert!(!r.is_null());
        for i in 0..70u8 {
            assert_eq!(*r.add(usize::from(i)), i);
        }
        A.dealloc(r, Layout::from_size_align(300, 8).unwrap());
    }
}

#[test]
/// Sending it back to the allocating thread would be contention.
fn cross_thread_free_lands_in_freeing_threads_cache() {
    let layout = Layout::from_size_align(256, 8).unwrap();
    let ptr = unsafe { A.alloc(layout) } as usize;
    let handle = std::thread::spawn(move || {
        unsafe { A.dealloc(ptr as *mut u8, layout) };

        let again = unsafe { A.alloc(layout) } as usize;
        assert_eq!(again, ptr);
        unsafe { A.dealloc(again as *mut u8, layout) };
    });
    handle.join().unwrap();
}

#[test]
fn multithread_stress_with_pattern_integrity() {
    let mut handles = Vec::new();
    for t in 0..8u8 {
        handles.push(std::thread::spawn(move || {
            let mut state = u64::from(t) * 2654435761 + 1;
            let mut lcg = move || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                state
            };
            let mut live: Vec<(usize, Layout, u8)> = Vec::new();
            for _ in 0..20_000 {
                if live.len() < 32 && lcg() % 3 != 0 {
                    let size = (lcg() % 3000 + 1) as usize;
                    let layout = Layout::from_size_align(size, 8).unwrap();
                    let p = unsafe { A.alloc(layout) };
                    assert!(!p.is_null());
                    let tag = (lcg() & 0xFF) as u8;
                    unsafe { std::ptr::write_bytes(p, tag, size) };
                    live.push((p as usize, layout, tag));
                } else if let Some((p, layout, tag)) = live.pop() {
                    unsafe {
                        for i in [0, layout.size() / 2, layout.size() - 1] {
                            assert_eq!(*(p as *mut u8).add(i), tag, "블록 내용 무결성");
                        }
                        A.dealloc(p as *mut u8, layout);
                    }
                }
            }
            for (p, layout, tag) in live {
                unsafe {
                    assert_eq!(*(p as *mut u8), tag);
                    A.dealloc(p as *mut u8, layout);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}
