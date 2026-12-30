use super::*;
use std::sync::atomic::AtomicI64;

#[test]
fn sparse_maps_release_reserved_buckets() {
    let mut map = HashMap::new();
    for key in 0..1024 {
        map.insert(key, key);
    }
    let high_water = map.capacity();
    map.retain(|key, _| *key == 0);
    shrink_if_sparse(&mut map);
    assert_eq!(map.get(&0), Some(&0));
    assert!(map.capacity() < high_water);

    map.clear();
    shrink_if_sparse(&mut map);
    assert_eq!(map.capacity(), 0);
}

#[test]
fn a_wait_past_the_clock_ends_as_late_as_the_clock_allows() {
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let second = Duration::from_secs(1);
    assert_eq!(instant_after(now, second), now + second);
    let wait = instant_after(now, Duration::MAX).duration_since(now);
    assert!(
        wait.checked_mul(2)
            .and_then(|twice| now.checked_add(twice))
            .is_none(),
        "시계가 담을 수 있는 시간의 절반도 기다리지 않습니다: {wait:?}"
    );
}

#[test]
fn uptime_keeps_pace_with_real_time() {
    use std::time::{Duration, Instant};
    // Windows reads the tick count, which moves in steps of up to about 16 ms.
    let step = Duration::from_millis(20);
    let real = Instant::now();
    let start = uptime();
    std::thread::sleep(Duration::from_millis(100));
    let moved = uptime() - start;
    let real = real.elapsed();
    assert!(
        moved + step >= Duration::from_millis(100) && moved <= real + step,
        "부팅 이후 시계가 실제 시간과 다르게 흐릅니다: {moved:?}, 실제 {real:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn uptime_is_the_kernels_uptime() {
    use std::time::Duration;
    let before = uptime();
    let proc = std::fs::read_to_string("/proc/uptime").unwrap();
    let after = uptime();
    let kernel = Duration::from_secs_f64(proc.split_whitespace().next().unwrap().parse().unwrap());
    // The kernel cuts its figure to hundredths of a second.
    assert!(
        before.saturating_sub(Duration::from_millis(10)) <= kernel && kernel <= after,
        "부팅 이후 시계가 커널의 가동 시간과 다릅니다: {before:?}..{after:?}, 커널 {kernel:?}"
    );
}

#[test]
fn a_deadline_keeps_its_distance_from_now_on_either_clock() {
    let clocks = Clocks {
        wall: 1_800_000_000,
        uptime: 5_000,
    };
    assert_eq!(clocks.uptime_of(1_800_000_600), 5_600);
    assert_eq!(clocks.wall_of(5_600), 1_800_000_600);
    assert_eq!(
        (clocks.uptime_of(1_700_000_000), clocks.wall_of(10)),
        (5_000, 1_800_000_000),
        "지난 시각은 지금으로 옮겨야 합니다"
    );
    // Without a battery-backed clock, the wall clock starts at 1970 shortly after boot.
    let unset = Clocks {
        wall: 4_990,
        uptime: 5_000,
    };
    for clocks in [clocks, unset] {
        assert_eq!(
            (clocks.uptime_of(u64::MAX), clocks.wall_of(u64::MAX)),
            (u64::MAX, u64::MAX),
            "끝나지 않는 기한은 어느 시계로 옮겨도 끝나지 않아야 합니다"
        );
    }
}

/// `wall` and `uptime` in milliseconds.
fn read(wall: u64, uptime: u64, kept: &AtomicI64) -> Clocks {
    let millis = std::time::Duration::from_millis;
    Clocks::read(millis(wall), millis(uptime), kept)
}

#[test]
fn only_a_wall_clock_set_or_slewed_against_uptime_counts_as_moved() {
    let moved_by = |step: i64| {
        let kept = AtomicI64::new(i64::MIN);
        let earlier = read(1_800_000_000_700, 5_000_000, &kept);
        [1, 300, 999, 600_000].map(|later| {
            let wall = (1_800_000_000_700_u64 + later).saturating_add_signed(step);
            read(wall, 5_000_000 + later, &kept).wall_moved_since(earlier)
        })
    };
    for step in [0, -700, 1_299] {
        assert_eq!(moved_by(step), [false; 4], "{step}ms");
    }
    for step in [-701, 1_300, -3_600_000, 3_600_000] {
        assert_eq!(moved_by(step), [true; 4], "{step}ms");
    }
}

#[test]
fn a_time_moved_to_the_wall_clock_and_back_is_the_same_until_the_wall_clock_moves() {
    let kept = AtomicI64::new(i64::MIN);
    let first = read(1_800_000_000_700, 5_000_000, &kept);
    let saved = first.wall_of(5_600);
    // The seconds of the two clocks start apart.
    for later in (0..2_000).step_by(100) {
        let next = read(1_800_000_000_700 + later, 5_000_000 + later, &kept);
        assert_eq!(
            next.uptime_of(saved),
            5_600,
            "벽시계가 움직이지 않았는데 시각을 옮길 때마다 어긋납니다"
        );
    }
    let set = read(1_800_003_600_700, 5_000_000, &kept);
    assert_eq!(set.wall, 1_800_003_600, "맞춘 벽시계를 따르지 않습니다");
    // Without a battery-backed clock, the wall clock starts at 1970 shortly after boot.
    let unset = read(4_990_000, 5_000_000, &kept);
    assert_eq!((unset.wall, unset.uptime), (4_990, 5_000));
}

#[test]
fn a_time_read_now_is_never_ahead_of_the_wall_clock() {
    for apart in (0..1_000).step_by(100) {
        for step in [-1_500, -300, 0, 300, 1_500] {
            let kept = AtomicI64::new(i64::MIN);
            read(1_800_000_000_000 + apart, 5_000_000, &kept);
            for later in (0..2_000).step_by(100) {
                let wall = (1_800_000_000_000 + apart + later).saturating_add_signed(step);
                let second = read(wall, 5_000_000 + later, &kept).wall;
                assert!(
                    (wall / 1_000 - 2..=wall / 1_000).contains(&second),
                    "벽시계 {wall}ms 를 {second}초로 읽었습니다"
                );
            }
        }
    }
}
