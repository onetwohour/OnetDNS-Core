use super::*;

#[test]
fn load_store() {
    let s = SnapshotCell::from_pointee(10u32);
    assert_eq!(*s.load(), 10);
    s.store(Arc::new(20));
    assert_eq!(*s.load(), 20);

    let a = s.load();
    s.store(Arc::new(30));
    assert_eq!(*a, 20);
    assert_eq!(*s.load(), 30);
}

#[test]
fn every_thread_sees_a_store_at_once() {
    let value = Arc::new(SnapshotCell::from_pointee(0usize));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let value = value.clone();
            std::thread::spawn(move || {
                assert_eq!(*value.load(), 0);
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    value.store(Arc::new(1));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let value = value.clone();
            std::thread::spawn(move || {
                assert_eq!(
                    *value.load(),
                    1,
                    "교체한 뒤에는 어느 스레드도 이전 값을 읽으면 안 됩니다"
                );
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}

#[test]
fn a_slot_a_store_has_not_cleared_yet_is_not_served() {
    let value = SnapshotCell::from_pointee(1u32);
    let old = value.load();
    value.store(Arc::new(2));
    // A store clears the slots one at a time; this one is put back as if not reached yet.
    let slots = value.slots();
    *slots[thread_slot(slots.len())].0.lock_recover() = Some((0, Arc::clone(&old.0)));
    assert_eq!(
        *value.load(),
        2,
        "다른 스레드가 새 값을 본 뒤에는 아직 비워지지 않은 슬롯의 이전 값을 내면 안 됩니다"
    );
}

#[test]
fn a_replaced_value_is_freed_once_no_snapshot_holds_it() {
    let first = Arc::new(1u32);
    let value = SnapshotCell::new(first.clone());
    let held = value.load();
    value.store(Arc::new(2));
    assert_eq!(
        Arc::strong_count(&first),
        2,
        "들고 있는 스냅샷이 이전 값을 붙잡습니다"
    );
    drop(held);
    assert_eq!(
        Arc::strong_count(&first),
        1,
        "슬롯이 교체된 값을 붙잡고 있으면 안 됩니다"
    );
}

#[test]
/// Otherwise one writer's change would be lost.
fn update_serializes_concurrent_writers() {
    let value = Arc::new(SnapshotCell::from_pointee(0usize));
    let mut threads = Vec::new();
    for _ in 0..8 {
        let value = value.clone();
        threads.push(std::thread::spawn(move || {
            for _ in 0..1_000 {
                value.update(|current| current + 1);
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(*value.load(), 8_000);
}
