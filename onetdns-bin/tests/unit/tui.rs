use super::*;

#[test]
fn only_changed_rows_are_drawn_each_over_a_cleared_line() {
    let shown = ["a".to_string(), "b".to_string()];
    let frame = ["a".to_string(), "c".to_string(), "d".to_string()];
    assert_eq!(
        changes(&frame, &shown),
        "\x1b[2;1H\x1b[2Kc\x1b[3;1H\x1b[2Kd"
    );
}

#[test]
/// The console shows the dashboard the start notice names, also when it is HTTPS only.
fn the_dashboard_row_names_an_https_only_dashboard() {
    let mut cfg = Config::default();
    assert_eq!(dashboard_url(&cfg), None);
    cfg.control_listen_https = Some("127.0.0.1:8443".parse().unwrap());
    assert_eq!(
        dashboard_url(&cfg).as_deref(),
        Some("https://127.0.0.1:8443/")
    );
    cfg.control_listen = Some("127.0.0.1:8553".parse().unwrap());
    assert_eq!(
        dashboard_url(&cfg).as_deref(),
        Some("http://127.0.0.1:8553/")
    );
}

#[test]
/// A generation still loading filters or opening listeners does not answer yet.
fn the_console_shows_serving_only_once_queries_are_answered() {
    let ready = Arc::new(AtomicBool::new(false));
    let mut feed = Feed {
        metrics: Arc::default(),
        generation: Arc::new(Mutex::new(Some(Generation {
            cfg: Arc::new(SnapshotCell::from_pointee(Config::default())),
            ready: ready.clone(),
            listeners: Arc::default(),
            upstreams: Arc::default(),
        }))),
        started: Instant::now(),
        rate: Rate::default(),
        usage: Usage::default(),
    };
    assert!(
        feed.status().serving.is_none(),
        "준비 전에 가동 중으로 표시했습니다"
    );
    ready.store(true, Ordering::Release);
    assert!(feed.status().serving.is_some());
}

#[test]
#[cfg(target_os = "linux")]
fn terminal_settings_survive_the_supervisor_exec() {
    let size = std::mem::size_of::<libc::termios>();
    let bytes: Vec<u8> = (0..size)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let console = ChildConsole(term::Saved::from_bytes(&bytes).unwrap());
    let text = console.encode();
    assert_eq!(ChildConsole::decode(&text).unwrap().0.to_bytes(), bytes);
    assert!(ChildConsole::decode(&text[1..]).is_none());
    assert!(ChildConsole::decode(&text[2..]).is_none());
    assert!(ChildConsole::decode(&"+1".repeat(size)).is_none());
}
