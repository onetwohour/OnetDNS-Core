use super::*;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

#[test]
fn advertisements_begin_with_the_announcement_and_go_out_every_interval() {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("소켓");
    let socket = Socket {
        fd: OwnedFd::from(udp),
        solicited: false,
    };
    let cfg = RaConfig {
        interval: 1,
        ..RaConfig::default()
    };
    let (shutdown, announce) = (Signal::default(), Signal::default());
    let sent = AtomicUsize::new(0);
    // The scope waits for the thread, so it stops before anything is checked.
    let (early, late, took) = std::thread::scope(|scope| {
        scope.spawn(|| {
            run(&socket, &cfg, &shutdown, &announce, || {
                sent.fetch_add(1, Ordering::Relaxed);
            });
        });
        std::thread::sleep(Duration::from_millis(200));
        let early = sent.load(Ordering::Relaxed);
        announce.raise();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(10);
        while sent.load(Ordering::Relaxed) < early + 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let took = started.elapsed();
        shutdown.raise();
        (early, sent.load(Ordering::Relaxed), took)
    });
    assert_eq!(early, 0, "확정 전에 광고했습니다");
    assert!(late >= 3, "확정 뒤에 {late}번만 광고했습니다");
    assert!(
        took < Duration::from_millis(3500),
        "간격 두 번에 {took:?} 걸렸습니다"
    );
}
