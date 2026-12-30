use super::*;
use crate::filters::compiled_cache::compiled_filter_fingerprint;
use onetdns_core::test_scratch::ScratchDir;
use std::path::Path;

const URL: &str = "https://lists.example/ads.txt";
const HOUR: Duration = Duration::from_secs(3600);

impl SourceStore {
    /// A store whose lists are in `dir` and whose downloads reach no server.
    pub(crate) fn offline(dir: &Path) -> Arc<Self> {
        Self::new(Some(dir.to_path_buf()), Arc::new(|_, _| Ok(Vec::new())))
    }

    pub(crate) fn offline_within(dir: &Path, room: usize) -> Arc<Self> {
        let mut store = Self::offline(dir);
        Arc::get_mut(&mut store).unwrap().room = room;
        store
    }

    /// Saves `list` as if it had just been downloaded.
    pub(crate) fn save(self: &Arc<Self>, source: &Source, list: &str) {
        let claim = self.claim(source).unwrap();
        receive(&claim, &ok("\"1\"", list)).unwrap();
    }
}

fn store(dir: &ScratchDir) -> Arc<SourceStore> {
    SourceStore::offline(&dir.join("lists"))
}

fn config(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

/// Takes `answer` as what the list server sent to a request for the claimed list.
fn receive(claim: &Claim, answer: &str) -> Result<bool, String> {
    let sent = claim.validators();
    let response = onetdns_http::Resp::parsed(answer.as_bytes());
    let download = claim.receive(sent, response)?;
    claim.commit(&FilterBuilds::default().idle_turn(), download)
}

fn ok(etag: &str, list: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n{list}",
        list.len()
    )
}

/// The rules a build reads for `source`.
fn rules(store: &SourceStore, source: &Source) -> Option<String> {
    let copies = store.copies(vec![source.clone()]);
    let text = std::io::read_to_string(copies.first()?.open().unwrap()).unwrap();
    Some(text)
}

fn set_updated(store: &SourceStore, source: &Source, updated_unix: u64) {
    let mut entries = store.entries.lock_recover();
    let saved = &mut entries.get_mut(source).unwrap().saved;
    saved.as_mut().unwrap().updated_unix = updated_unix;
}

#[test]
fn active_lists_are_unique_and_keep_their_order() {
    let cfg = config(
        "blocklist_urls = [\"https://b.example/\", \"https://a.example/\", \
         \"https://b.example/\", \"https://off.example/\"]\n\
         disabled_blocklist_urls = [\"https://off.example/\"]\n\
         rpz_urls = [\"https://b.example/\"]\n\
         parental_control = true\n",
    );
    let blocklists = [
        "https://b.example/",
        "https://a.example/",
        PARENTAL_LISTS[0],
    ];
    let mut expected: Vec<Source> = blocklists.into_iter().map(Source::blocklist).collect();
    expected.push(Source {
        kind: Kind::Rpz,
        url: "https://b.example/".to_string(),
    });
    assert_eq!(active(&cfg), expected);
}

#[test]
fn a_304_keeps_the_rules_and_takes_the_new_validators() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let source = Source::blocklist(URL);
    let claim = store.claim(&source).unwrap();
    assert!(
        receive(&claim, "HTTP/1.1 304 Not Modified\r\n\r\n").is_err(),
        "사본이 없는데 바뀌지 않았다는 답을 받아들였습니다"
    );

    let list = "! Title: 광고\n||ads.example^\n";
    assert_eq!(receive(&claim, &ok("\"1\"", list)), Ok(true));
    let saved = store.status(&source).saved.unwrap();
    assert_eq!((saved.title.as_str(), saved.rules), ("광고", 1));

    set_updated(&store, &source, 0);
    let unchanged = "HTTP/1.1 304 Not Modified\r\nETag: \"2\"\r\n\r\n";
    assert_eq!(
        receive(&claim, unchanged),
        Ok(false),
        "바뀌지 않은 목록을 다시 빌드하게 합니다"
    );
    assert_eq!(rules(&store, &source).as_deref(), Some(list));
    assert_eq!(claim.validators().etag.as_deref(), Some("\"2\""));
    assert_ne!(store.status(&source).saved.unwrap().updated_unix, 0);
}

#[test]
/// A changed fingerprint would recompile the engine on every refresh.
fn only_a_changed_list_changes_the_fingerprint() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let source = Source::blocklist(URL);
    let fingerprint = || {
        let copies = store.copies(vec![source.clone()]);
        compiled_filter_fingerprint(&Config::default(), &[], &copies)
    };
    store.save(&source, "||ads.example^\n");
    let before = fingerprint();

    let claim = store.claim(&source).unwrap();
    let unchanged = "HTTP/1.1 304 Not Modified\r\nETag: \"longer\"\r\n\r\n";
    receive(&claim, unchanged).unwrap();
    assert_eq!(fingerprint(), before);
    receive(&claim, &ok("\"3\"", "||ads.example^\n||more.example^\n")).unwrap();
    assert_ne!(fingerprint(), before);
}

#[test]
/// Another server can share the config directory.
fn a_304_does_not_stand_for_a_copy_saved_after_the_request() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let source = Source::blocklist(URL);
    let claim = store.claim(&source).unwrap();
    receive(&claim, &ok("\"1\"", "||old.example^\n")).unwrap();
    let sent = claim.validators();
    receive(&claim, &ok("\"2\"", "||new.example^\n")).unwrap();

    let unchanged = onetdns_http::Resp::parsed(b"HTTP/1.1 304 Not Modified\r\n\r\n");
    let download = claim.receive(sent, unchanged).unwrap();
    let turn = FilterBuilds::default();
    assert!(claim.commit(&turn.idle_turn(), download).is_err());
    assert_eq!(claim.validators().etag.as_deref(), Some("\"2\""));
    assert_eq!(rules(&store, &source).as_deref(), Some("||new.example^\n"));
}

#[test]
fn a_refused_download_leaves_the_saved_copy() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let source = Source::blocklist(URL);
    let claim = store.claim(&source).unwrap();
    receive(&claim, &ok("\"1\"", "||ads.example^\n")).unwrap();
    for (answer, reason) in [
        (
            ok("\"2\"", "<html><body>Sign in</body></html>"),
            "not a filter list",
        ),
        (ok("\"2\"", "! moved\n"), "no rules"),
        (
            "HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n".to_string(),
            "HTTP status 500",
        ),
    ] {
        let error = receive(&claim, &answer).unwrap_err();
        assert!(error.contains(reason), "{reason}: {error}");
        assert_eq!(rules(&store, &source).as_deref(), Some("||ads.example^\n"));
    }
}

#[test]
/// A build that failed on the copy would keep the server from starting.
fn a_copy_that_cannot_be_read_is_fetched_again() {
    let dir = ScratchDir::new();
    let source = Source::blocklist(URL);
    let path = dir.join("lists").join(source.file_name());
    let claim = store(&dir).claim(&source).unwrap();
    receive(&claim, &ok("\"1\"", "||ads.example^\n")).unwrap();

    let restarted = store(&dir);
    assert_eq!(
        rules(&restarted, &source).as_deref(),
        Some("||ads.example^\n")
    );
    std::fs::remove_file(&path).unwrap();
    assert!(rules(&restarted, &source).is_none());
    assert_eq!(restarted.due(&[source.clone()], None), [source.clone()]);

    let mut damaged = format!("{}\n# onetdns-updated:7\n||", source.url_line()).into_bytes();
    damaged.push(0xff);
    std::fs::write(&path, damaged).unwrap();
    let restarted = store(&dir);
    assert!(rules(&restarted, &source).is_none());
    assert_eq!(restarted.due(&[source.clone()], None), [source.clone()]);
}

#[test]
fn lists_are_due_without_a_copy_and_together_once_one_is_a_period_old() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let sources = ["https://a.example/", "https://b.example/"].map(Source::blocklist);
    store.adopt(&sources);
    assert_eq!(store.due(&sources, None), sources, "받은 적 없는 목록");

    for source in &sources {
        store.save(source, "||ads.example^\n");
    }
    assert!(store.due(&sources, Some(HOUR)).is_empty(), "방금 받은 목록");

    let now = unix_now();
    for updated in [now - HOUR.as_secs(), now + 2 * HOUR.as_secs()] {
        set_updated(&store, &sources[1], updated);
        assert_eq!(store.due(&sources, Some(HOUR)), sources);
        assert!(
            store.due(&sources, None).is_empty(),
            "주기가 없으면 오래된 목록도 다시 받지 않아야 합니다"
        );
    }
}

#[test]
fn a_list_that_keeps_failing_is_tried_after_ever_longer_waits() {
    let minute = Duration::from_secs(60);
    let start = Uptime::now();
    let at = |minutes: u32| start.checked_add(minutes * minute).unwrap();
    let once = Failure {
        error: String::new(),
        first: start,
        last: start,
    };
    let failing = Failure {
        last: at(3),
        ..once.clone()
    };

    assert!(once.retry_due(start, None));
    assert!(!failing.retry_due(at(5), None));
    assert!(failing.retry_due(at(6), None));
    assert!(
        failing.retry_due(at(5), Some(2 * minute)),
        "기다리는 시간은 갱신 주기보다 길지 않아야 합니다"
    );
    let next = Failure::after(Some(failing), "again".to_string());
    assert_eq!((next.first, next.error.as_str()), (start, "again"));
}

#[test]
fn a_failed_download_is_shown_until_one_works() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let source = Source::blocklist(URL);
    let claim = store.claim(&source).unwrap();
    let stop = Arc::<Signal>::default();
    assert!(claim.refresh(&FilterBuilds::default(), &stop).is_err());
    let status = store.status(&source);
    assert!(status.error.is_some() && status.saved.is_none());

    receive(&claim, &ok("\"1\"", "||ads.example^\n")).unwrap();
    let status = store.status(&source);
    assert!(status.error.is_none() && status.saved.is_some());

    stop.raise();
    assert!(claim.refresh(&FilterBuilds::default(), &stop).is_err());
    assert!(
        store.status(&source).error.is_none(),
        "멈춘 갱신을 실패로 기록했습니다"
    );
}

#[test]
fn a_list_left_out_of_the_running_engine_says_why_until_an_engine_holds_it() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let [large, small] = ["https://a.example/", "https://b.example/"].map(Source::blocklist);
    store.save(&large, "||large.example^\n");
    store.save(&small, "||small.example^\n");
    let applied = || [&large, &small].map(|source| store.status(source).applied_rules());
    store.leave_out(vec![(large.clone(), "no room".to_string())]);
    assert_eq!(store.status(&large).left_out.as_deref(), Some("no room"));
    assert!(store.status(&small).left_out.is_none());
    assert_eq!(applied(), [0, 1]);
    store.leave_out(Vec::new());
    assert!(store.status(&large).left_out.is_none());
    assert_eq!(applied(), [1, 1]);
}

#[test]
fn one_job_at_a_time_fetches_a_list() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let source = Source::blocklist(URL);
    let claim = store.claim(&source).unwrap();
    assert!(store.claim(&source).is_none());
    assert!(store
        .claim(&Source::blocklist("https://b.example/"))
        .is_some());
    drop(claim);
    assert!(store.claim(&source).is_some());
}

#[test]
fn a_list_that_left_the_config_loses_its_copy() {
    let dir = ScratchDir::new();
    let store = store(&dir);
    let preset = Source::blocklist(SAFE_BROWSING_LISTS[0]);
    let [kept, removed, adding] =
        ["kept", "removed", "adding"].map(|name| Source::blocklist(&format!("https://{name}/")));
    for source in [&preset, &kept, &removed, &adding] {
        store.save(source, "||ads.example^\n");
    }
    let claim = store.claim(&adding).unwrap();
    let cfg = SnapshotCell::from_pointee(config(
        "blocklist_urls = [\"https://kept/\"]\ndisabled_blocklist_urls = [\"https://kept/\"]\n",
    ));
    let present = |source: &Source| dir.join("lists").join(source.file_name()).exists();

    store.drop_unconfigured(&FilterBuilds::default(), &cfg);
    assert!(!present(&removed), "지운 목록의 사본이 남았습니다");
    assert!(store.status(&removed).saved.is_none());
    assert!(present(&kept), "끈 목록의 사본을 지웠습니다");
    assert!(present(&preset), "꺼진 내장 목록의 사본을 지웠습니다");
    assert!(present(&adding), "추가하고 있는 목록의 사본을 지웠습니다");

    drop(claim);
    store.drop_unconfigured(&FilterBuilds::default(), &cfg);
    assert!(!present(&adding), "추가하지 못한 목록의 사본이 남았습니다");
}
