use super::*;

#[test]
fn the_catalog_is_fetched_once_a_day_and_after_a_failure_sooner() {
    let resolver: HostResolver = Arc::new(|_, _| Ok(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut refresh = CatalogRefresh::default();
    assert!(refresh.due(Uptime::now()));
    assert!(!refresh.run_if_due(&resolver, None, &stop));
    assert!(refresh.failure.is_some() && refresh.due(Uptime::now()));

    let now = Uptime::now();
    refresh.failure = None;
    refresh.fetched_at = Some(now);
    assert!(!refresh.due(now));
    assert!(refresh.due(now.checked_add(CHECK_INTERVAL).unwrap()));

    stop.store(true, Ordering::Relaxed);
    refresh.fetched_at = None;
    assert!(!refresh.run_if_due(&resolver, None, &stop));
    assert!(
        refresh.failure.is_none(),
        "멈춘 다운로드를 실패로 기록했습니다"
    );
}
