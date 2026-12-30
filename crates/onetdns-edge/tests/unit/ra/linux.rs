use super::*;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

#[test]
fn nothing_goes_out_before_the_announcement() {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("소켓");
    let socket = Socket {
        fd: OwnedFd::from(udp),
        solicited: false,
    };
    let cfg = RaConfig {
        interval: 1,
        ..RaConfig::default()
    };
    let (shutdown, announce) = (AtomicBool::new(false), AtomicBool::new(false));
    let sent = AtomicUsize::new(0);
    // The scope waits for the thread, so it stops before anything is checked.
    let (early, late) = std::thread::scope(|scope| {
        scope.spawn(|| {
            run(&socket, &cfg, &shutdown, &announce, || {
                sent.fetch_add(1, Ordering::Relaxed);
            });
        });
        std::thread::sleep(SHUTDOWN_POLL);
        let early = sent.load(Ordering::Relaxed);
        announce.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(10);
        while sent.load(Ordering::Relaxed) == early && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        shutdown.store(true, Ordering::Relaxed);
        (early, sent.load(Ordering::Relaxed))
    });
    assert_eq!(early, 0, "확정 전에 광고했습니다");
    assert!(late > 0, "확정 뒤에도 광고하지 않습니다");
}

#[test]
fn no_wait_runs_past_the_next_advertisement() {
    let interval = Duration::from_secs(4);
    assert_eq!(
        next_wait(interval, Duration::from_millis(3_900)),
        Duration::from_millis(100)
    );
    assert_eq!(next_wait(interval, interval * 2), Duration::ZERO);
    assert_eq!(next_wait(interval, Duration::ZERO), SHUTDOWN_POLL);
}
