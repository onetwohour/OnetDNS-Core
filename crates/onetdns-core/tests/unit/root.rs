use super::*;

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

#[test]
fn only_a_wall_clock_set_or_slewed_against_uptime_counts_as_moved() {
    let earlier = Clocks {
        wall: 1_800_000_000,
        uptime: 5_000,
    };
    let later = |wall| Clocks {
        wall,
        uptime: 5_600,
    };
    assert!(
        !later(1_800_000_600).wall_moved_since(earlier),
        "함께 흐른 두 시계는 움직인 것이 아닙니다"
    );
    assert!(
        !later(1_800_000_602).wall_moved_since(earlier)
            && !later(1_800_000_598).wall_moved_since(earlier),
        "초 단위로 하나씩 읽으면 2초까지는 시계가 움직이지 않아도 어긋납니다"
    );
    assert!(later(1_800_000_603).wall_moved_since(earlier));
    assert!(
        later(1_800_000_597).wall_moved_since(earlier),
        "뒤로 맞춘 벽시계도 움직인 것입니다"
    );
}

#[test]
fn a_time_moved_to_the_wall_clock_and_back_is_the_same_until_the_wall_clock_moves() {
    let kept = std::sync::atomic::AtomicI64::new(i64::MIN);
    let first = Clocks::read(1_800_000_000, 5_000, &kept);
    // Two whole-second reads straddle a second of one clock and not of the other.
    for wall in [1_799_999_998, 1_800_000_002] {
        let next = Clocks::read(wall, 5_000, &kept);
        assert_eq!(
            (next.uptime_of(first.wall_of(5_600)), next.wall),
            (5_600, 1_800_000_000),
            "벽시계가 움직이지 않았는데 시각을 옮길 때마다 어긋납니다"
        );
    }
    let set = Clocks::read(1_800_000_003, 5_000, &kept);
    assert_eq!(set.wall, 1_800_000_003, "맞춘 벽시계를 따르지 않습니다");
    assert!(set.wall_moved_since(first));
    assert_eq!(
        Clocks::read(1_800_000_002, 5_000, &kept).wall,
        1_800_000_003
    );
    // Without a battery-backed clock, the wall clock starts at 1970 shortly after boot.
    let unset = Clocks::read(4_990, 5_000, &kept);
    assert_eq!((unset.wall, unset.uptime), (4_990, 5_000));
    assert_eq!(Clocks::read(4_991, 5_000, &kept).wall, 4_990);
}
