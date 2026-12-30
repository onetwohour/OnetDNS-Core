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
    let sampled: Vec<_> = (0..9).filter_map(|_| counter.sampled()).collect();
    assert_eq!(sampled, [1, 2, 4, 8]);
}
