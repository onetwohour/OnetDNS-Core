use super::*;

thread_local! {
    pub(super) static REFILLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn fills_and_varies() {
    let a: [u8; 32] = random_array();
    let b: [u8; 32] = random_array();

    assert_ne!(a, b);

    assert!(a.iter().any(|&x| x != 0));
    assert!(try_random_array::<32>().is_ok());
}

#[test]
fn ephemeral_random_is_distinct_and_refills_in_chunks() {
    EPHEMERAL_RANDOM.with(|slot| *slot.borrow_mut() = EphemeralRandomBuffer::empty());
    REFILLS.with(|count| count.set(0));

    let first = ephemeral_random_array::<32>();
    let second = ephemeral_random_array::<32>();
    assert_ne!(first, second);
    assert!(first.iter().any(|byte| *byte != 0));

    for _ in 0..100 {
        let _ = ephemeral_random_array::<2>();
    }
    assert_eq!(REFILLS.with(std::cell::Cell::get), 1);
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-core --release bench_ephemeral_random -- --ignored --nocapture"]
fn bench_ephemeral_random() {
    const ITERATIONS: usize = 200_000;

    let started = std::time::Instant::now();
    let mut direct_sink = 0u8;
    for _ in 0..ITERATIONS {
        let case = random_array::<32>();
        let id = random_array::<2>();
        direct_sink ^= case[0] ^ id[0];
    }
    let direct = started.elapsed();

    let started = std::time::Instant::now();
    let mut buffered_sink = 0u8;
    for _ in 0..ITERATIONS {
        let case = ephemeral_random_array::<32>();
        let id = ephemeral_random_array::<2>();
        buffered_sink ^= case[0] ^ id[0];
    }
    let buffered = started.elapsed();
    std::hint::black_box((direct_sink, buffered_sink));

    println!(
        "DNS entropy pair: direct={:.1} ns buffered={:.1} ns speedup={:.2}x",
        direct.as_nanos() as f64 / ITERATIONS as f64,
        buffered.as_nanos() as f64 / ITERATIONS as f64,
        direct.as_secs_f64() / buffered.as_secs_f64()
    );
}
