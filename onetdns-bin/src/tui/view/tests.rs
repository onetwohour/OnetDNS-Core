use super::*;

fn visible(row: &str) -> String {
    let mut out = String::new();
    let mut chars = row.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            for ch in chars.by_ref() {
                if ch.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn status() -> Status {
    Status {
        version: "1.2.3",
        serving: Some(("personal", "forward")),
        uptime: Duration::from_secs(7_380),
        usage: Usage::default(),
        traffic: Some(Traffic {
            per_second: Some(12.0),
            recent: vec![2.0, 4.0, 8.0, 12.0],
            total: 12_345,
            blocked: 3_086,
            cache_hit_pct: Some(60.0),
            latency_ms: Some(3.25),
        }),
        dashboard: Some("http://127.0.0.1:8553/".to_string()),
        listeners: vec![
            ("do53-udp", "127.0.0.1:53".to_string()),
            ("do53-tcp", "127.0.0.1:53".to_string()),
        ],
        upstreams: vec![UpstreamStatReport {
            label: "1.1.1.1:53".to_string(),
            key: String::new(),
            queries: 10,
            ok: 9,
            fail: 1,
            ewma_ms: 12.4,
        }],
        level: Level::Info,
    }
}

fn push_line(log: &mut Log, index: usize) {
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "test.line",
        &format!("line {index}"),
        "",
    );
}

fn log_with(count: usize) -> Log {
    let mut log = Log::new();
    for index in 0..count {
        push_line(&mut log, index);
    }
    log
}

fn draw(status: &Status, log: &Log, view: &mut View, cols: usize, rows: usize) -> Vec<String> {
    render(status, log, view, cols, rows)
        .iter()
        .map(|row| visible(row))
        .collect()
}

fn screen(status: &Status, log: &Log, cols: usize, rows: usize) -> Vec<String> {
    draw(status, log, &mut View::default(), cols, rows)
}

/// The log rows of a 100 by 20 screen: `status()` takes the rows above 7, the footer row 19.
fn pane(log: &Log, view: &mut View) -> Vec<String> {
    draw(&status(), log, view, 100, 20)[7..19].to_vec()
}

/// Presses `key` and draws a frame. Returns the entry at the paused bottom and the last log row.
fn press(view: &mut View, log: &Log, key: Key) -> (Option<u64>, String) {
    view.key(key, Level::Info, Instant::now());
    let rows = pane(log, view);
    let last = rows.last().map_or("", |row| row.trim_end()).to_string();
    (view.bottom.map(|spot| spot.seq), last)
}

#[test]
fn every_row_fills_the_screen_except_the_last() {
    for cols in [80, 120, 60, 41, 20] {
        let mut view = View::default();
        let rows = render(&status(), &log_with(3), &mut view, cols, 20);
        assert_eq!(rows.len(), 20);
        for row in &rows[..19] {
            assert_eq!(text_width(&visible(row)), cols, "{row:?}");
        }
        assert_eq!(text_width(&visible(&rows[19])), cols - 1);
    }
}

#[test]
fn the_status_reads_top_down() {
    let text = screen(&status(), &log_with(3), 100, 20);
    assert!(
        text[0].starts_with(" ◆ OnetDNS 1.2.3   personal · forward"),
        "{}",
        text[0]
    );
    assert!(text[0].ends_with("● serving   up 2h 03m "), "{}", text[0]);
    assert!(
        text[1].contains("QUERIES/S") && text[1].contains("LATENCY"),
        "{}",
        text[1]
    );
    assert!(text[2].contains("12.0 ▂▃▆█"), "{}", text[2]);
    assert!(
        text[2].contains("12,345") && text[2].contains("25.0%  ━━"),
        "{}",
        text[2]
    );
    assert!(
        text[2].contains("3.2 ms") || text[2].contains("3.3 ms"),
        "{}",
        text[2]
    );
    assert!(
        text[3].starts_with("  Dashboard  http://127.0.0.1:8553/"),
        "{}",
        text[3]
    );
    assert!(
        text[4].contains("do53-udp 127.0.0.1:53 · do53-tcp 127.0.0.1:53"),
        "{}",
        text[4]
    );
    assert!(
        text[5].contains("● 1.1.1.1:53     12 ms   10.0% failed"),
        "{}",
        text[5]
    );
    assert!(text[6].starts_with("── Log ─ level info ─"), "{}", text[6]);
    assert!(text[6].ends_with(" following ──"), "{}", text[6]);
    assert!(text[9].contains("INFO  test.line  line 2"), "{}", text[9]);
    assert!(text[10].trim().is_empty());
    assert!(
        text[19].starts_with(" q quit   p pause   l level"),
        "{}",
        text[19]
    );
}

#[test]
/// Usage is the first thing the title drops, so a narrow screen still shows the state.
fn the_title_shows_process_usage_when_it_fits() {
    let mut status = status();
    status.usage = Usage {
        cpu_pct: Some(3.25),
        resident: Some(42 * 1024 * 1024),
    };
    let wide = screen(&status, &log_with(1), 100, 20);
    assert!(
        wide[0].ends_with("● serving   cpu 3.2% · mem 42 MiB   up 2h 03m "),
        "{}",
        wide[0]
    );
    let narrow = screen(&status, &log_with(1), 70, 20);
    assert!(
        narrow[0].ends_with("● serving   up 2h 03m "),
        "{}",
        narrow[0]
    );

    status.usage.cpu_pct = None;
    status.usage.resident = Some(3 * 1024 * 1024 * 1024 / 2);
    let first_second = screen(&status, &log_with(1), 100, 20);
    assert!(
        first_second[0].ends_with("● serving   mem 1.5 GiB   up 2h 03m "),
        "{}",
        first_second[0]
    );
}

#[test]
/// A mode cut short reads as the other, and a version cut short as an older one.
fn the_title_shows_each_word_whole_or_not_at_all() {
    for mode in ["personal", "public"] {
        let mut status = status();
        status.serving = Some((mode, "forward"));
        let words = [
            "◆", "OnetDNS", "1.2.3", mode, "·", "forward", "●", "serving", "up", "2h", "03m",
        ];
        for cols in 10..80 {
            let text = visible(&title(&status, cols));
            for word in text.split_whitespace() {
                assert!(words.contains(&word), "{cols}열: {text:?}");
            }
            if cols > " ◆ OnetDNS 1.2.3 ".len() + mode.len() {
                assert!(text.contains(mode), "{cols}열에 모드가 없습니다: {text:?}");
            }
        }
    }
}

#[test]
/// The uptime is as wide from one second to the next, so what fits beside it stays; the state
/// stays longest.
fn the_title_keeps_its_parts_as_time_passes() {
    let shown = |seconds: u64, cols: usize| {
        let mut status = status();
        status.uptime = Duration::from_secs(seconds);
        let text = visible(&title(&status, cols));
        (text.contains("● serving"), text.contains(" up "))
    };
    for cols in 40..90 {
        for (one, other) in [(65, 75), (3_605, 4_205), (86_400, 122_400)] {
            assert_eq!(
                shown(one, cols),
                shown(other, cols),
                "{cols}열, {one}초와 {other}초"
            );
        }
    }
    assert_eq!(
        shown(75, 61),
        (true, false),
        "가동 시간보다 상태가 먼저입니다"
    );
}

#[test]
fn narrow_screens_put_the_metrics_on_one_line() {
    let text = screen(&status(), &log_with(1), 60, 20);
    assert!(
        text[1].starts_with(" queries/s 12.0 · total 12,345 · blocked 25.0%"),
        "{}",
        text[1]
    );
    assert!(text[2].starts_with("  Dashboard"), "{}", text[2]);
}

#[test]
/// With room for one status row the metrics take one line, so their figures stay on screen.
fn a_screen_seven_rows_high_shows_the_metrics_on_one_line() {
    let text = screen(&status(), &log_with(5), 100, 7);
    assert!(
        text[1].starts_with(" queries/s 12.0 · total 12,345 · blocked 25.0%"),
        "{}",
        text[1]
    );
    assert!(text[2].starts_with("── Log"), "{}", text[2]);
    assert!(text[5].contains("line 4"), "{}", text[5]);
}

#[test]
/// A figure cut short reads as a smaller one, so the line ends before a metric that does not fit.
fn one_line_metrics_never_cut_a_figure() {
    let traffic = status().traffic.unwrap();
    let full = visible(&metric_rows(&traffic, 200, 1)[0])
        .trim_end()
        .to_string();
    for cols in 15..100 {
        let shown = visible(&metric_rows(&traffic, cols, 1)[0])
            .trim_end()
            .to_string();
        assert!(full.starts_with(&shown), "{cols}: {shown}");
        let rest = &full[shown.len()..];
        assert!(
            rest.is_empty() || rest.starts_with(" · "),
            "{cols}: {shown}"
        );
    }
}

#[test]
/// A total wider than its tile would push the next figure off its label.
fn a_total_too_wide_for_its_tile_is_shortened() {
    let mut traffic = status().traffic.unwrap();
    traffic.total = 123_456_789_012;
    traffic.blocked = traffic.total / 4;
    let rows: Vec<String> = metric_rows(&traffic, 74, 2)
        .iter()
        .map(|row| visible(row))
        .collect();
    assert!(rows[1].contains("123.5G"), "{}", rows[1]);
    let column = rows[0].find("BLOCKED").unwrap();
    let value: String = rows[1].chars().skip(column).take(5).collect();
    assert_eq!(value, "25.0%", "{}", rows[1]);
}

#[test]
fn long_totals_shorten_to_four_figures() {
    assert_eq!(compact(999), "999");
    assert_eq!(compact(1_000), "1.0k");
    assert_eq!(compact(999_949), "999.9k");
    assert_eq!(compact(999_960), "1.0M");
    assert_eq!(compact(123_456_789_012), "123.5G");
    assert_eq!(compact(u64::MAX), "18.4E");
}

#[test]
/// A share's bar starts after the widest share, so a larger share never draws a shorter bar.
fn a_share_bar_starts_in_one_place() {
    let bar = |blocked| {
        let mut traffic = status().traffic.unwrap();
        traffic.total = 4;
        traffic.blocked = blocked;
        let row = visible(&metric_rows(&traffic, 80, 2)[1]);
        // The BLOCKED tile at this width: 15 columns from column 32.
        let tile: String = row.chars().skip(32).take(15).collect();
        let start = tile.find('━').map(|at| tile[..at].chars().count());
        (start, tile.matches('━').count())
    };
    assert_eq!(bar(1), bar(4));
    assert_eq!(bar(4), (Some(7), 6));
}

#[test]
/// A dash is a figure not measured yet; 0.0% is a measured share that rounds to 0.
fn figures_without_a_measurement_show_a_dash() {
    let mut status = status();
    status.traffic = Some(Traffic {
        per_second: None,
        recent: Vec::new(),
        total: 0,
        blocked: 0,
        cache_hit_pct: None,
        latency_ms: None,
    });
    let text = screen(&status, &log_with(1), 100, 20);
    let shown: Vec<&str> = text[2].split_whitespace().collect();
    assert_eq!(shown, ["-", "0", "-", "-", "-"]);
}

#[test]
fn a_short_screen_keeps_log_rows() {
    let text = screen(&status(), &log_with(10), 80, 8);
    assert_eq!(text.len(), 8);
    assert!(text[3].starts_with("── Log"), "{}", text[3]);
    for (row, line) in text[4..7].iter().zip(7..) {
        assert!(row.contains(&format!("line {line}")), "{row}");
    }
}

#[test]
/// A panel cut short by the screen's height says on its last row how many it left out.
fn short_panels_say_how_many_rows_they_left_out() {
    let mut status = status();
    status.upstreams = (1..=3)
        .map(|n| UpstreamStatReport {
            label: format!("10.0.0.{n}:53"),
            key: String::new(),
            queries: 1,
            ok: 1,
            fail: 0,
            ewma_ms: 1.0,
        })
        .collect();
    let text = screen(&status, &log_with(5), 100, 12);
    assert!(text[5].contains("● 10.0.0.1:53"), "{}", text[5]);
    assert_eq!(text[6].trim(), "+2 more", "{}", text[6]);
    assert!(text[7].starts_with("── Log"), "{}", text[7]);

    status.listeners = (1..=12)
        .map(|n| ("doh", format!("10.0.0.{n}:443")))
        .collect();
    let text = screen(&status, &log_with(5), 100, 10);
    assert!(text[4].trim_end().ends_with("+8 more"), "{}", text[4]);
    assert!(text[5].starts_with("── Log"), "{}", text[5]);
}

#[test]
/// A count cut short reads as a smaller one, so it goes whole, shorter, or as an ellipsis.
fn a_count_of_rows_left_out_is_never_cut() {
    let upstreams: Vec<UpstreamStatReport> = (0..15)
        .map(|n| UpstreamStatReport {
            label: format!("10.0.0.{n}:53"),
            key: String::new(),
            queries: 1,
            ok: 1,
            fail: 0,
            ewma_ms: 1.0,
        })
        .collect();
    let listeners: Vec<(&str, String)> = (0..15)
        .map(|n| ("doh", format!("10.0.0.{n}:443")))
        .collect();
    let count = |row: &String| {
        let text = visible(row);
        let count = text.split_whitespace().find(|word| word.starts_with('+'));
        (count.map(str::to_string), text)
    };
    for cols in 1..60 {
        let upstream = upstream_rows(cols, &upstreams, MAX_UPSTREAM_ROWS);
        let (shown, text) = count(upstream.last().unwrap());
        assert!(
            matches!(shown.as_deref(), None | Some("+11")),
            "{cols}열: {text:?}"
        );
        if cols >= "  +11 more".len() {
            assert_eq!(text.trim(), "+11 more", "{cols}열");
        }
        for row in listener_rows(cols, &listeners, 1) {
            let (shown, text) = count(&row);
            let whole = shown.as_deref().is_none_or(|shown| {
                let left = listeners.len() - text.matches("doh").count();
                shown == format!("+{left}")
            });
            assert!(whole, "{cols}열: {text:?}");
        }
    }
}

#[test]
fn wide_characters_never_overflow_a_row() {
    let mut log = Log::new();
    log.push(
        Some(Level::Warn),
        "12:00:00".to_string(),
        "config.path",
        &"경로=C:\\Users\\홍길동\\설정".repeat(4),
        "key=값",
    );
    let mut view = View::default();
    for row in render(&status(), &log, &mut view, 41, 12) {
        assert!(text_width(&visible(&row)) <= 41, "{row:?}");
    }
}

#[test]
fn a_wrapped_entry_keeps_its_color_on_the_next_row() {
    let mut log = Log::new();
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "e",
        "",
        &"k=v ".repeat(30),
    );
    let entry = log.get(0).unwrap();
    let rows = entry_rows(entry, 50);
    assert!(rows.len() > 1);
    assert!(rows[1].contains(MUTED), "{:?}", rows[1]);
    assert!(visible(&rows[1]).starts_with(&" ".repeat(15)));
}

#[test]
fn words_wrap_whole_unless_longer_than_a_row() {
    let mut log = Log::new();
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "e",
        "",
        "short upstream=9.9.9.9:53",
    );
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "e",
        "",
        &"x".repeat(60),
    );
    let rows: Vec<String> = entry_rows(log.get(0).unwrap(), 40)
        .iter()
        .map(|row| visible(row))
        .collect();
    assert_eq!(rows[0].trim_end(), "12:00:00 INFO  e  short");
    assert_eq!(rows[1].trim(), "upstream=9.9.9.9:53");
    let rows = entry_rows(log.get(1).unwrap(), 40);
    assert_eq!(rows.len(), 3);
    assert!(visible(&rows[0]).ends_with('x'));
}

#[test]
fn a_full_width_space_breaks_a_line_and_a_no_break_space_does_not() {
    let mut log = Log::new();
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "e",
        "가나다라마바\u{3000}사아자차카타",
        "",
    );
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "e",
        "",
        "short aaaaaaaaaa\u{a0}bbbbbbbbbb",
    );
    // One column left after the a's: the full-width space does not fit there.
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "e",
        &format!("{}\u{3000}x", "a".repeat(21)),
        "",
    );
    let rows = |seq| -> Vec<String> {
        entry_rows(log.get(seq).unwrap(), 40)
            .iter()
            .map(|row| visible(row))
            .collect()
    };
    assert_eq!(rows(0)[1].trim(), "사아자차카타", "{:?}", rows(0));
    assert_eq!(
        rows(1)[1].trim(),
        "aaaaaaaaaa\u{a0}bbbbbbbbbb",
        "{:?}",
        rows(1)
    );
    assert_eq!(rows(2).len(), 2, "{:?}", rows(2));
    assert_eq!(rows(2)[1].trim(), "x", "{:?}", rows(2));
}

#[test]
fn long_upstream_names_are_cut() {
    assert_eq!(clipped("1.1.1.1:53", 10), "1.1.1.1:53");
    assert_eq!(clipped("https://dns.google/dns-query", 10), "https://d…");
    assert_eq!(clipped("가나다", 4), "가…");
    let upstream = UpstreamStatReport {
        label: "https://a-very-long-resolver-name.example/dns-query".to_string(),
        key: String::new(),
        queries: 10,
        ok: 10,
        fail: 0,
        ewma_ms: 9.0,
    };
    let row = visible(&upstream_rows(80, &[upstream], MAX_UPSTREAM_ROWS)[0]);
    assert!(row.contains("https://a-very-long-resolver-na…"), "{row}");
    assert!(row.trim_end().ends_with("0.0% failed"), "{row}");
}

#[test]
/// The figures give way before the name, so every row still says which server it is.
fn narrow_screens_keep_upstream_names_before_figures() {
    let upstream = UpstreamStatReport {
        label: "https://dns.example/dns-query".to_string(),
        key: String::new(),
        queries: 10,
        ok: 9,
        fail: 1,
        ewma_ms: 12.0,
    };
    let row = |cols| {
        visible(&upstream_rows(cols, &[upstream.clone()], MAX_UPSTREAM_ROWS)[0])
            .trim_end()
            .to_string()
    };
    let name = "https://dns.example/dns-query";
    assert!(
        row(80).ends_with(&format!("{name}     12 ms   10.0% failed")),
        "{}",
        row(80)
    );
    assert!(
        row(60).ends_with(&format!("{name}     12 ms")),
        "{}",
        row(60)
    );
    assert!(row(44).ends_with(name), "{}", row(44));
    assert!(row(30).ends_with("https://dns.ex…"), "{}", row(30));
}

#[test]
fn the_plain_log_joins_the_parts() {
    let mut log = Log::new();
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "a.b",
        "Did it",
        "n=1",
    );
    log.push(None, "12:00:01".to_string(), "", "Dashboard: http://x/", "");
    let lines: Vec<String> = log.lines().collect();
    assert_eq!(
        lines,
        [
            "12:00:00  a.b  Did it  n=1",
            "12:00:01  Dashboard: http://x/"
        ]
    );
}

#[test]
fn many_listeners_say_how_many_did_not_fit() {
    let items: Vec<(&'static str, String)> = (0..40)
        .map(|i| ("doh", format!("10.0.0.{i}:443")))
        .collect();
    let rows = listener_rows(60, &items, 2);
    assert_eq!(rows.len(), 2);
    let last = visible(&rows[1]);
    let shown: usize = rows
        .iter()
        .map(|row| visible(row).matches("doh ").count())
        .sum();
    assert!(
        last.trim_end().ends_with(&format!("+{} more", 40 - shown)),
        "{last}"
    );
}

#[test]
/// The count of listeners left out is never cut, and an address too long for its row ends in a
/// mark rather than in a shorter port.
fn listener_rows_mark_what_they_leave_out() {
    let items: Vec<(&'static str, String)> = (1..=5)
        .map(|i| ("doh", format!("10.0.0.{i}:443")))
        .collect();
    let rows: Vec<String> = listener_rows(35, &items, 3)
        .iter()
        .map(|row| visible(row))
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2].trim(), "+3 more", "{rows:?}");

    let long = [(
        "doh",
        "[2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff]:443".to_string(),
    )];
    let row = visible(&listener_rows(40, &long, 3)[0]);
    assert!(row.trim_end().ends_with('…'), "{row}");
}

#[test]
fn a_dashboard_address_too_long_for_its_row_ends_in_a_mark() {
    let text = screen(&status(), &log_with(1), 33, 20);
    assert_eq!(text[2], "  Dashboard  http://127.0.0.1:85…");
}

#[test]
fn the_rate_graph_scales_to_its_peak() {
    assert_eq!(sparkline(&[0.0, 5.0, 10.0], 5), "▁▅█");
    assert_eq!(sparkline(&[0.0, 0.0], 2), "▁▁");
    assert_eq!(sparkline(&[1.0, 2.0, 3.0, 4.0], 2), "▆█");
}

#[test]
fn upstreams_are_colored_by_how_often_they_fail() {
    let upstream = |ok, fail| UpstreamStatReport {
        label: "u".to_string(),
        key: String::new(),
        queries: ok + fail,
        ok,
        fail,
        ewma_ms: 1.0,
    };
    let dot = |ok, fail| upstream_rows(80, &[upstream(ok, fail)], MAX_UPSTREAM_ROWS)[0].clone();
    assert!(dot(100, 0).contains(OK));
    assert!(dot(90, 10).contains(WARN));
    assert!(dot(50, 50).contains(BAD));
    assert!(visible(&dot(0, 0)).contains("no answers yet"));
}

#[test]
fn numbers_are_grouped_by_thousands() {
    assert_eq!(grouped(0), "0");
    assert_eq!(grouped(999), "999");
    assert_eq!(grouped(1_000), "1,000");
    assert_eq!(grouped(12_345_678), "12,345,678");
}

#[test]
fn scrolling_stops_following_and_end_resumes() {
    let log = log_with(50);
    let mut view = View::default();
    pane(&log, &mut view);
    let (bottom, last) = press(&mut view, &log, Key::Up);
    assert_eq!(bottom, Some(48));
    assert!(last.ends_with("line 48"), "{last}");
    assert_eq!(press(&mut view, &log, Key::PageUp).0, Some(36));
    assert_eq!(press(&mut view, &log, Key::Home).0, Some(11));
    let (bottom, last) = press(&mut view, &log, Key::PageUp);
    assert_eq!(bottom, Some(11), "the first page stays on screen");
    assert!(last.ends_with("line 11"), "{last}");
    press(&mut view, &log, Key::PageDown);
    assert_eq!(press(&mut view, &log, Key::PageDown).0, Some(35));
    assert_eq!(press(&mut view, &log, Key::End).0, None);
    assert_eq!(press(&mut view, &log, Key::Char('p')).0, Some(49));
    assert_eq!(
        press(&mut view, &log, Key::Down).0,
        None,
        "scrolling past the newest line follows again"
    );
}

#[test]
/// A page moves by the rows the pane shows, so an entry taller than the pane is read in full.
fn pages_move_by_screen_rows_through_wrapped_entries() {
    let mut log = Log::new();
    for index in 0..8 {
        log.push(
            Some(Level::Info),
            "12:00:00".to_string(),
            "e",
            &format!("entry {index}"),
            &"k=v ".repeat(60),
        );
    }
    log.push(
        Some(Level::Info),
        "12:00:00".to_string(),
        "e",
        "long",
        &"k=v ".repeat(400),
    );
    let tape: Vec<String> = (log.first..log.end())
        .flat_map(|seq| entry_rows(log.get(seq).unwrap(), 100))
        .map(|row| visible(&row))
        .collect();
    assert!(
        log.height(8, 100) > 12,
        "the last entry is taller than the pane"
    );
    let mut view = View::default();
    let mut end = tape.len();
    assert_eq!(pane(&log, &mut view), tape[end - 12..end]);
    while end > 12 {
        view.key(Key::PageUp, Level::Info, Instant::now());
        end = end.saturating_sub(12).max(12);
        assert_eq!(pane(&log, &mut view), tape[end - 12..end], "up to {end}");
    }
    while end < tape.len() {
        view.key(Key::PageDown, Level::Info, Instant::now());
        end = (end + 12).min(tape.len());
        assert_eq!(pane(&log, &mut view), tape[end - 12..end], "down to {end}");
    }
    assert_eq!(view.bottom, None);
}

#[test]
/// Lines that arrive after a frame do not move the place a key starts from.
fn keys_move_from_what_the_screen_showed() {
    let mut log = log_with(30);
    let mut view = View::default();
    pane(&log, &mut view);
    for index in 30..33 {
        push_line(&mut log, index);
    }
    let (bottom, last) = press(&mut view, &log, Key::Up);
    assert_eq!(bottom, Some(28));
    assert!(last.ends_with("line 28"), "{last}");
}

#[test]
/// Keys wait for the next frame, so they move by the height it has.
fn home_shows_the_first_line_after_the_screen_shrinks() {
    let log = log_with(50);
    let mut view = View::default();
    draw(&status(), &log, &mut view, 100, 40);
    view.key(Key::Home, Level::Info, Instant::now());
    let text = draw(&status(), &log, &mut view, 100, 12);
    assert!(text[6].starts_with("── Log"), "{}", text[6]);
    assert!(text[7].trim_end().ends_with("line 0"), "{}", text[7]);
    assert!(text[10].trim_end().ends_with("line 3"), "{}", text[10]);
}

#[test]
fn a_paused_view_stays_put_while_lines_arrive() {
    let mut log = log_with(5);
    let mut view = View::default();
    pane(&log, &mut view);
    view.key(Key::Char('p'), Level::Info, Instant::now());
    log.push(Some(Level::Info), "12:00:01".to_string(), "new", "", "");
    let text = draw(&status(), &log, &mut view, 100, 20);
    assert!(!text.iter().any(|row| row.contains("new")));
    assert!(text[6].ends_with(" paused ──"), "{}", text[6]);
    assert!(text[19].contains(" p resume "), "{}", text[19]);
}

#[test]
/// The ring drops the oldest lines while the view is paused; the view then shows the oldest it
/// still holds and says why.
fn a_paused_view_says_when_its_lines_left_the_ring() {
    let mut log = log_with(20);
    let mut view = View::default();
    pane(&log, &mut view);
    press(&mut view, &log, Key::Char('p'));
    for index in 20..LOG_LINES + 40 {
        push_line(&mut log, index);
    }
    let text = draw(&status(), &log, &mut view, 100, 20);
    assert!(
        text[6].ends_with(" paused · lines dropped ──"),
        "{}",
        text[6]
    );
    assert!(text[7].trim_end().ends_with("line 40"), "{}", text[7]);
    view.key(Key::Down, Level::Info, Instant::now());
    let text = draw(&status(), &log, &mut view, 100, 20);
    assert!(text[6].ends_with(" paused ──"), "{}", text[6]);
}

#[test]
/// A narrow bar cuts its title, not the state, so a pause that lost its lines still says so.
fn a_narrow_log_bar_keeps_its_state_whole() {
    let view = View {
        bottom: Some(Spot { seq: 0, row: 0 }),
        dropped: true,
        ..View::default()
    };
    for cols in " paused · lines dropped ".chars().count()..60 {
        let bar = visible(&log_bar(&status(), &view, cols));
        assert!(bar.contains(" paused · lines dropped "), "{cols}열: {bar}");
    }
}

#[test]
/// Keys pressed between two frames go on from each other, so going down past the newest row
/// follows, as it does a frame at a time.
fn keys_between_frames_go_on_from_each_other() {
    let log = log_with(50);
    let mut view = View::default();
    pane(&log, &mut view);
    press(&mut view, &log, Key::Up);
    assert_eq!(press(&mut view, &log, Key::Up).0, Some(47));
    for _ in 0..3 {
        view.key(Key::Down, Level::Info, Instant::now());
    }
    let text = draw(&status(), &log, &mut view, 100, 20);
    assert_eq!(
        view.bottom, None,
        "최신 행을 지나 내려가도 따라가지 않습니다"
    );
    assert!(text[6].ends_with(" following ──"), "{}", text[6]);
}

#[test]
fn quitting_takes_a_second_q_in_time() {
    let start = Instant::now();
    let press = |view: &mut View, key: char, after: Duration| {
        view.key(Key::Char(key), Level::Info, start + after)
    };

    let mut view = View::default();
    assert_eq!(press(&mut view, 'q', Duration::ZERO), Action::None);
    assert_eq!(press(&mut view, 'q', Duration::from_secs(1)), Action::Quit);

    let mut view = View::default();
    press(&mut view, 'q', Duration::ZERO);
    assert_eq!(press(&mut view, 'q', QUIT_WINDOW), Action::None, "too late");

    let mut view = View::default();
    press(&mut view, 'q', Duration::ZERO);
    press(&mut view, 'x', Duration::ZERO);
    assert_eq!(
        press(&mut view, 'q', Duration::ZERO),
        Action::None,
        "another key disarms"
    );

    assert_eq!(
        View::default().key(Key::Interrupt, Level::Info, start),
        Action::Quit
    );
}

#[test]
fn the_level_key_cycles_through_four_levels() {
    let mut view = View::default();
    let mut level = Level::Trace;
    let mut seen = Vec::new();
    for _ in 0..5 {
        let Action::SetLevel(next) = view.key(Key::Char('l'), level, Instant::now()) else {
            panic!("l must set a level");
        };
        seen.push(next);
        level = next;
    }
    assert_eq!(
        seen,
        [
            Level::Error,
            Level::Warn,
            Level::Info,
            Level::Debug,
            Level::Error
        ]
    );
}

#[test]
fn the_ring_drops_the_oldest_line() {
    let log = log_with(LOG_LINES + 5);
    assert_eq!(log.first, 5);
    assert_eq!(
        log.get(5).map(|entry| entry.message.as_str()),
        Some("line 5")
    );
    assert!(log.get(4).is_none());
}
