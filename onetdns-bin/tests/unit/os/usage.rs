use super::*;

use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn this_process_reads_its_own_memory() {
    let (available, used) = own_memory().expect("이 프로세스의 메모리");
    assert!(available > 0 && used > 0, "{available} {used}");
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn this_process_reads_its_own_cpu_time() {
    let before = own_cpu_time().expect("이 프로세스의 CPU 시간");
    let started = std::time::Instant::now();
    let mut spin = 0u64;
    while started.elapsed() < Duration::from_millis(200) {
        spin = std::hint::black_box(spin.wrapping_add(1));
    }
    let after = own_cpu_time().expect("이 프로세스의 CPU 시간");
    // Windows counts in clock ticks of about 16 ms, so only growth is certain.
    assert!(after > before, "{before:?} {after:?}");
}
