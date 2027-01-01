use super::*;

#[test]
fn no_size_means_the_part_of_memory_kept_for_responses() {
    let by_memory = Capacity::from(0);
    assert_eq!(by_memory, Capacity::ByMemory);
    let part = Holder::ResponseCaches.bytes();
    assert_eq!(by_memory.bytes(), part);
    assert_eq!(by_memory.entries(), part / ENTRY_ALLOWANCE);
    assert!(Arc::ptr_eq(by_memory.leftover(), unsized_caches()));
}

#[test]
fn a_size_counts_whole_answers_in_what_the_settings_leave() {
    let sized = Capacity::from(3);
    assert_eq!(sized, Capacity::Entries(3));
    assert_eq!((sized.entries(), sized.bytes()), (3, 3 * ENTRY_ALLOWANCE));
    assert!(Arc::ptr_eq(sized.leftover(), caches()));
    assert_eq!(Capacity::Entries(usize::MAX).bytes(), usize::MAX);
}
