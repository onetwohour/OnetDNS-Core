use super::*;
use onetdns_core::memory::{Budget, Share};
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn the_catalog_is_fetched_once_a_day_and_after_a_failure_sooner() {
    let resolver: HostResolver = Arc::new(|_, _| Ok(Vec::new()));
    let stop = Arc::<Signal>::default();
    let mut refresh = CatalogRefresh::default();
    assert!(refresh.due(Uptime::now()));
    assert!(!refresh.run_if_due(&resolver, None, &stop));
    assert!(refresh.failure.is_some() && refresh.due(Uptime::now()));

    let now = Uptime::now();
    refresh.failure = None;
    refresh.fetched_at = Some(now);
    assert!(!refresh.due(now));
    assert!(refresh.due(now.checked_add(CHECK_INTERVAL).unwrap()));

    stop.raise();
    refresh.fetched_at = None;
    assert!(!refresh.run_if_due(&resolver, None, &stop));
    assert!(
        refresh.failure.is_none(),
        "멈춘 다운로드를 실패로 기록했습니다"
    );
}

#[test]
fn a_newer_catalog_is_saved_as_it_was_received() {
    let dir = ScratchDir::new();
    let folder = dir.join("lists");
    let current = include_str!("../../../../crates/onetdns-filter/services.json");
    let newer = current.replacen("\"revision\": 1,", "\"revision\": 9,", 1);
    let take = |text: &str| {
        let mut received = Buffer::new(Share::new(Arc::new(Budget::new(1 << 20))));
        assert!(received.append(text.as_bytes()));
        take(&received, Some(&folder))
    };
    assert_eq!(take(current), Ok(false));
    assert!(!folder.try_exists().unwrap());
    assert!(take(&newer[1..]).is_err());

    assert_eq!(take(&newer), Ok(true));
    let saved = std::fs::read_to_string(folder.join(CACHE_FILE)).unwrap();
    assert_eq!(saved, newer);
    assert_eq!(services::current().revision, 9);
}
