use super::*;

#[test]
fn counts_from_many_threads_add_up() {
    let counter = Counter::default();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..1_000 {
                    counter.add(3);
                }
            });
        }
    });
    assert_eq!(counter.total(), 24_000);
}

#[test]
fn a_thread_samples_its_powers_of_two() {
    let counter = Counter::default();
    for call in 1..=9 {
        let sampled = [1, 2, 4, 8].contains(&call).then_some(call);
        assert_eq!(counter.sampled(), sampled, "{call}");
    }
}
