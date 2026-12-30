//! What the console shows. Built from plain values, so it is tested without a terminal.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use onetdns_core::log::Level;
use onetdns_forward::UpstreamStatReport;

use super::width::{char_width, text_width};

const LOG_LINES: usize = 2000;
/// A second q within this time quits.
const QUIT_WINDOW: Duration = Duration::from_secs(3);
const LABEL_WIDTH: usize = 13;
/// Rows the listener panel takes at most; the last one says how many did not fit.
const MAX_LISTENER_ROWS: usize = 3;
/// Rows the upstream panel takes at most, the count of those left out included.
const MAX_UPSTREAM_ROWS: usize = 5;
/// The status rows give way so the log keeps at least this many.
const MIN_LOG_ROWS: usize = 3;
/// Rate samples kept for the graph, one a second.
pub(super) const RATE_HISTORY: usize = 60;
/// The metric tiles, left to right.
const METRICS: [&str; 5] = ["QUERIES/S", "TOTAL", "BLOCKED", "CACHE HITS", "LATENCY"];
/// Below this, the metrics share one line of text instead of a tile each.
const MIN_TILE_WIDTH: usize = 14;
/// A share reads at most this wide, so its bar starts in one place whatever it reads.
const SHARE_WIDTH: usize = "100.0%".len();
/// Columns after an upstream's name: its average reply time, then the share that failed.
const LATENCY_WIDTH: usize = "  12345 ms".len();
const FAILED_WIDTH: usize = "   100.0% failed".len();
/// Where a log line may wrap. A no-break space is not among them.
const BREAKS: [char; 2] = [' ', '\u{3000}'];
/// Shares of failed answers at which an upstream turns amber, then red.
const FLAKY: f64 = 0.05;
const FAILING: f64 = 0.2;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
// The dashboard's dark theme, as the nearest of the 256 standard terminal colors.
const ACCENT: &str = "\x1b[38;5;110m";
const OK: &str = "\x1b[38;5;108m";
const WARN: &str = "\x1b[38;5;179m";
const BAD: &str = "\x1b[38;5;174m";
const MUTED: &str = "\x1b[38;5;246m";
const LINE: &str = "\x1b[38;5;239m";
/// The title and key bars, which set their own text color so a light terminal stays readable.
const BAR: &str = "\x1b[48;5;236;38;5;252m";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Key {
    Char(char),
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Interrupt,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    None,
    Quit,
    SetLevel(Level),
}

struct Entry {
    /// `None` for lines the server prints itself, such as the dashboard address.
    level: Option<Level>,
    time: String,
    /// Empty for lines the server prints itself.
    event: String,
    message: String,
    fields: String,
}

impl Entry {
    fn parts(&self) -> impl Iterator<Item = &str> {
        [&self.event, &self.message, &self.fields]
            .into_iter()
            .map(String::as_str)
            .filter(|part| !part.is_empty())
    }
}

pub(super) struct Log {
    entries: VecDeque<Entry>,
    /// Sequence number of the oldest entry.
    first: u64,
}

impl Log {
    pub(super) const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            first: 0,
        }
    }

    pub(super) fn push(
        &mut self,
        level: Option<Level>,
        time: String,
        event: &str,
        message: &str,
        fields: &str,
    ) {
        if self.entries.len() == LOG_LINES {
            self.entries.pop_front();
            self.first += 1;
        }
        self.entries.push_back(Entry {
            level,
            time,
            event: event.to_string(),
            message: message.to_string(),
            fields: fields.to_string(),
        });
    }

    /// Each entry as a line of plain text, oldest first.
    pub(super) fn lines(&self) -> impl Iterator<Item = String> + '_ {
        self.entries.iter().map(|entry| {
            let mut line = entry.time.clone();
            for part in entry.parts() {
                line.push_str("  ");
                line.push_str(part);
            }
            line
        })
    }

    /// One past the newest entry.
    fn end(&self) -> u64 {
        self.first + self.entries.len() as u64
    }

    fn get(&self, seq: u64) -> Option<&Entry> {
        self.entries
            .get(usize::try_from(seq.checked_sub(self.first)?).ok()?)
    }

    /// The last row of the newest entry; `None` while the log is empty.
    fn newest(&self, cols: usize) -> Option<Spot> {
        let seq = self.end().checked_sub(1)?;
        let entry = self.get(seq)?;
        Some(Spot {
            seq,
            row: entry_rows(entry, cols).len() - 1,
        })
    }

    fn height(&self, seq: u64, cols: usize) -> usize {
        self.get(seq)
            .map_or(1, |entry| entry_rows(entry, cols).len())
    }

    /// `spot` on this log at this width: the oldest row once its entry has left the ring, and its
    /// entry's last row when the entry wraps into fewer rows.
    fn clamp(&self, spot: Spot, cols: usize) -> Spot {
        if spot.seq < self.first {
            return Spot {
                seq: self.first,
                row: 0,
            };
        }
        Spot {
            row: spot.row.min(self.height(spot.seq, cols) - 1),
            ..spot
        }
    }

    /// `spot` moved `by` rows, down when positive. It stops at the first row and the last.
    fn step(&self, mut spot: Spot, by: isize, cols: usize) -> Spot {
        let mut left = by.unsigned_abs();
        while left > 0 {
            if by < 0 {
                if spot.row >= left {
                    spot.row -= left;
                    break;
                }
                if spot.seq <= self.first {
                    spot.row = 0;
                    break;
                }
                left -= spot.row + 1;
                spot.seq -= 1;
                spot.row = self.height(spot.seq, cols) - 1;
            } else {
                let last = self.height(spot.seq, cols) - 1;
                if spot.row + left <= last {
                    spot.row += left;
                    break;
                }
                if spot.seq + 1 >= self.end() {
                    spot.row = last;
                    break;
                }
                left -= last - spot.row + 1;
                spot.seq += 1;
                spot.row = 0;
            }
        }
        spot
    }
}

/// A row of the log: an entry, and a row of its text as wrapped at the screen's width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Spot {
    seq: u64,
    row: usize,
}

#[derive(Default)]
pub(super) struct View {
    /// The bottom row while paused or scrolled; `None` follows new lines.
    bottom: Option<Spot>,
    /// Scroll keys pressed since the last frame. The next frame moves from what the last one
    /// showed and pages by its own height, so lines that arrived meanwhile and a resize count.
    moves: Vec<Key>,
    /// The bottom row of the last frame.
    shown: Option<Spot>,
    /// The paused rows left the ring, so the view shows the oldest rows it still holds.
    dropped: bool,
    quit_armed: Option<Instant>,
}

impl View {
    pub(super) fn key(&mut self, key: Key, level: Level, now: Instant) -> Action {
        let armed = self
            .quit_armed
            .take()
            .is_some_and(|at| now - at < QUIT_WINDOW);
        match key {
            Key::Interrupt => return Action::Quit,
            Key::Char('q' | 'Q') if armed => return Action::Quit,
            Key::Char('q' | 'Q') => self.quit_armed = Some(now),
            Key::Char('l' | 'L') => return Action::SetLevel(next_level(level)),
            Key::Char('p' | 'P')
            | Key::Up
            | Key::Down
            | Key::PageUp
            | Key::PageDown
            | Key::Home
            | Key::End => self.moves.push(key),
            Key::Char(_) => {}
        }
        Action::None
    }

    /// Applies the keys pressed since the last frame to a pane `pane` rows high, and returns the
    /// row its bottom shows.
    fn settle(&mut self, log: &Log, cols: usize, pane: usize) -> Option<Spot> {
        let Some(newest) = log.newest(cols) else {
            self.moves.clear();
            return None;
        };
        let page = isize::try_from(pane).unwrap_or(isize::MAX);
        let oldest = Spot {
            seq: log.first,
            row: 0,
        };
        // The bottom of the first page: moves stop here, so the pane stays full.
        let top = log.step(oldest, page - 1, cols);
        let mut at = self.bottom.or(self.shown);
        for key in std::mem::take(&mut self.moves) {
            let from = log.clamp(at.unwrap_or(newest), cols);
            // Reaching the newest row follows again.
            let to = |spot: Spot| Some(spot.max(top)).filter(|spot| *spot != newest);
            self.bottom = match key {
                Key::Up => to(log.step(from, -1, cols)),
                Key::Down => to(log.step(from, 1, cols)),
                Key::PageUp => to(log.step(from, -page, cols)),
                Key::PageDown => to(log.step(from, page, cols)),
                Key::Home => to(top),
                Key::End => None,
                _ => match self.bottom {
                    Some(_) => None,
                    None => Some(from),
                },
            };
            // The next key goes on from here, not from the last frame.
            at = Some(self.bottom.unwrap_or(newest));
            self.dropped = false;
        }
        if let Some(spot) = self.bottom {
            self.dropped |= spot.seq < log.first;
            self.bottom = Some(if spot.seq < log.first {
                top
            } else {
                log.clamp(spot, cols)
            });
        }
        Some(self.bottom.unwrap_or(newest))
    }

    pub(super) fn expire(&mut self, now: Instant) {
        if self
            .quit_armed
            .is_some_and(|at| now.saturating_duration_since(at) >= QUIT_WINDOW)
        {
            self.quit_armed = None;
        }
    }
}

/// Error, warn, info, debug, then back to error.
fn next_level(level: Level) -> Level {
    match level {
        Level::Error => Level::Warn,
        Level::Warn => Level::Info,
        Level::Info => Level::Debug,
        Level::Debug | Level::Trace => Level::Error,
    }
}

pub(super) struct Traffic {
    /// `None` until a second has been measured.
    pub(super) per_second: Option<f64>,
    /// The last RATE_HISTORY rates, oldest first.
    pub(super) recent: Vec<f64>,
    pub(super) total: u64,
    pub(super) blocked: u64,
    /// `None` before the cache was asked.
    pub(super) cache_hit_pct: Option<f64>,
    /// `None` before a query was timed.
    pub(super) latency_ms: Option<f64>,
}

/// What this process uses; `None` where the platform does not tell.
#[derive(Clone, Copy, Default)]
pub(super) struct Usage {
    /// Share of one core over the last second.
    pub(super) cpu_pct: Option<f64>,
    /// Resident bytes; the working set on Windows.
    pub(super) resident: Option<u64>,
}

pub(super) struct Status {
    pub(super) version: &'static str,
    /// Mode and backend; `None` until the server answers queries.
    pub(super) serving: Option<(&'static str, &'static str)>,
    pub(super) uptime: Duration,
    pub(super) usage: Usage,
    pub(super) traffic: Option<Traffic>,
    pub(super) dashboard: Option<String>,
    /// Kind and bound address.
    pub(super) listeners: Vec<(&'static str, String)>,
    pub(super) upstreams: Vec<UpstreamStatReport>,
    pub(super) level: Level,
}

/// Screen rows, each exactly as wide as the screen except the last, which stops one column short
/// so a terminal that wraps at the margin does not scroll.
pub(super) fn render(
    status: &Status,
    log: &Log,
    view: &mut View,
    cols: usize,
    rows: usize,
) -> Vec<String> {
    if rows == 0 || cols == 0 {
        return Vec::new();
    }
    let room = rows - 1;
    let mut out = vec![title(status, cols)];
    // The panels give way so the log keeps its bar and MIN_LOG_ROWS rows.
    out.extend(status_rows(
        status,
        cols,
        room.saturating_sub(MIN_LOG_ROWS + 2),
    ));
    out.truncate(room);
    let bar = out.len() < room;
    let pane = room - out.len() - usize::from(bar);
    let log_rows = log_pane(log, view, cols, pane);
    if bar {
        out.push(log_bar(status, view, cols));
    }
    out.extend(log_rows);
    out.push(footer(view, cols.saturating_sub(1)));
    out
}

fn title(status: &Status, cols: usize) -> String {
    let mut row = Row::bar(cols);
    row.paint(ACCENT);
    row.text(" ◆ ");
    row.plain();
    row.add(BOLD);
    row.text("OnetDNS");
    // The version and the mode go whole or not at all: cut short, each reads as another.
    let version = format!(" {}", status.version);
    if row.width + text_width(&version) <= cols {
        row.paint(MUTED);
        row.text(&version);
    }
    if let Some((mode, backend)) = status.serving {
        let both = format!("{mode} · {backend}");
        let room = cols - row.width;
        let fits = [(3, both.as_str()), (1, both.as_str()), (3, mode), (1, mode)]
            .into_iter()
            .find(|(gap, text)| gap + text_width(text) <= room);
        if let Some((gap, text)) = fits {
            row.plain();
            row.text(&" ".repeat(gap));
            row.text(text);
        }
    }
    let (dot, state) = match status.serving {
        Some(_) => (OK, "serving"),
        None => (WARN, "starting"),
    };
    let up = format!("up {}", uptime(status.uptime));
    let usage = usage_text(status.usage);
    let width = |extras: &[&str]| {
        let extras: usize = extras.iter().map(|extra| 3 + text_width(extra)).sum();
        2 + text_width(state) + extras + 1
    };
    // The usage gives way first, then the uptime, and the state last.
    let all = [usage.as_str(), up.as_str()];
    let options: [&[&str]; 3] = [&all[usize::from(usage.is_empty())..], &all[1..], &[]];
    let extras = options
        .into_iter()
        .find(|extras| row.width + 3 + width(extras) <= cols);
    if let Some(extras) = extras {
        row.plain();
        row.pad_to(cols - width(extras));
        row.paint(dot);
        row.text("● ");
        row.plain();
        row.text(state);
        row.paint(MUTED);
        for extra in extras {
            row.text(&format!("   {extra}"));
        }
        row.text(" ");
    }
    row.plain();
    row.finish()
}

/// The panels under the title in at most `height` rows. Each gets the rows the ones above it
/// left, so a panel cut short says itself what it left out.
fn status_rows(status: &Status, cols: usize, height: usize) -> Vec<String> {
    let mut rows = Vec::new();
    if let Some(traffic) = &status.traffic {
        rows.extend(metric_rows(traffic, cols, height));
    }
    if let Some(url) = status.dashboard.as_deref().filter(|_| rows.len() < height) {
        let mut row = Row::new(cols);
        label(&mut row, "Dashboard");
        row.paint(ACCENT);
        row.text(&clipped(url, cols.saturating_sub(LABEL_WIDTH)));
        rows.push(row.finish());
    }
    let left = height - rows.len();
    rows.extend(listener_rows(
        cols,
        &status.listeners,
        left.min(MAX_LISTENER_ROWS),
    ));
    let left = height - rows.len();
    rows.extend(upstream_rows(
        cols,
        &status.upstreams,
        left.min(MAX_UPSTREAM_ROWS),
    ));
    rows
}

/// What a metric tile draws after its value.
enum Gauge {
    None,
    Rates,
    /// A percentage, in a color.
    Share(f64, &'static str),
}

/// A label row over a value row, one tile per metric; one line of text when the screen is too
/// narrow for tiles or leaves them a single row.
fn metric_rows(traffic: &Traffic, cols: usize, height: usize) -> Vec<String> {
    if height == 0 {
        return Vec::new();
    }
    let measured = |value: Option<f64>, unit: &str| {
        value.map_or("-".to_string(), |value| format!("{value:.1}{unit}"))
    };
    let share = |share: Option<f64>, color| {
        let gauge = share.map_or(Gauge::None, |share| Gauge::Share(share, color));
        (measured(share, "%"), gauge)
    };
    let blocked =
        (traffic.total > 0).then(|| traffic.blocked as f64 * 100.0 / traffic.total as f64);
    let tile = cols.saturating_sub(2) / METRICS.len();
    let tiles = tile >= MIN_TILE_WIDTH && height >= 2;
    let mut total = grouped(traffic.total);
    // A tile keeps a column between its figure and the next tile.
    if tiles && text_width(&total) >= tile {
        total = compact(traffic.total);
    }
    let values = [
        (measured(traffic.per_second, ""), Gauge::Rates),
        (total, Gauge::None),
        share(blocked, BAD),
        share(traffic.cache_hit_pct, OK),
        (measured(traffic.latency_ms, " ms"), Gauge::None),
    ];
    if !tiles {
        return vec![metric_line(&values, cols)];
    }
    let mut labels = Row::new(cols);
    let mut row = Row::new(cols);
    for (index, (name, (value, gauge))) in METRICS.iter().zip(&values).enumerate() {
        let start = 2 + index * tile;
        labels.plain();
        labels.pad_to(start);
        labels.paint(MUTED);
        labels.text(name);
        row.plain();
        row.pad_to(start);
        row.add(BOLD);
        row.text(value);
        row.plain();
        let figure = match gauge {
            Gauge::Share(..) => SHARE_WIDTH,
            _ => text_width(value),
        };
        row.pad_to(start + figure + 1);
        let room = (start + tile).saturating_sub(row.width + 2);
        match gauge {
            Gauge::Rates if room >= 4 => {
                row.paint(ACCENT);
                row.text(&sparkline(&traffic.recent, room.min(16)));
            }
            Gauge::Share(share, color) if room >= 4 => meter(&mut row, *share, room.min(10), color),
            _ => {}
        }
    }
    vec![labels.finish(), row.finish()]
}

/// The metrics on one line, each whole or not at all: a figure cut short reads as a smaller one.
fn metric_line(values: &[(String, Gauge)], cols: usize) -> String {
    const SEPARATOR: &str = " · ";
    let mut row = Row::new(cols);
    row.text(" ");
    for (index, (name, (value, _))) in METRICS.iter().zip(values).enumerate() {
        let name = name.to_ascii_lowercase();
        let separator = if index > 0 { SEPARATOR } else { "" };
        if row.width + text_width(separator) + text_width(&name) + 1 + text_width(value) > cols {
            break;
        }
        row.paint(LINE);
        row.text(separator);
        row.paint(MUTED);
        row.text(&format!("{name} "));
        row.plain();
        row.add(BOLD);
        row.text(value);
    }
    row.finish()
}

/// A count in at most four figures and an SI prefix, for a tile too narrow for every digit.
fn compact(number: u64) -> String {
    let mut value = number as f64;
    let mut prefix = "";
    for next in ["k", "M", "G", "T", "P", "E"] {
        // Under 999.95, one decimal never rounds up to 1000.0.
        if value < 999.95 {
            break;
        }
        value /= 1000.0;
        prefix = next;
    }
    if prefix.is_empty() {
        number.to_string()
    } else {
        format!("{value:.1}{prefix}")
    }
}

/// The newest `width` rates, each scaled to the largest shown.
fn sparkline(rates: &[f64], width: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let shown = &rates[rates.len().saturating_sub(width)..];
    let peak = shown.iter().copied().fold(0.0_f64, f64::max);
    shown
        .iter()
        .map(|&rate| {
            let step = if peak > 0.0 {
                (rate / peak * 7.0).round() as usize
            } else {
                0
            };
            BARS[step.min(7)]
        })
        .collect()
}

/// `percent` of `width` cells in `color`, the rest dimmed.
fn meter(row: &mut Row, percent: f64, width: usize, color: &'static str) {
    let filled = ((percent / 100.0).clamp(0.0, 1.0) * width as f64).round() as usize;
    row.paint(color);
    row.text(&"━".repeat(filled));
    row.paint(LINE);
    row.text(&"━".repeat(width - filled));
}

/// Listeners separated by dots, continued on at most `max_rows` rows. The last row says how many
/// did not fit, and gives up addresses for the count rather than cut it.
fn listener_rows(
    cols: usize,
    listeners: &[(&'static str, String)],
    max_rows: usize,
) -> Vec<String> {
    const SEPARATOR: &str = " · ";
    let room = cols.saturating_sub(LABEL_WIDTH).max(1);
    // An address longer than a row is cut with a mark, never silently inside its port.
    let width_of =
        |(kind, address): &(&str, String)| (text_width(kind) + 1 + text_width(address)).min(room);
    let line_width = |line: &[&(&str, String)]| {
        line.iter().map(|item| width_of(item)).sum::<usize>()
            + text_width(SEPARATOR) * line.len().saturating_sub(1)
    };
    let mut lines: Vec<Vec<&(&str, String)>> = Vec::new();
    for item in listeners {
        match lines.last_mut() {
            Some(line) if line_width(line) + text_width(SEPARATOR) + width_of(item) <= room => {
                line.push(item);
            }
            _ => lines.push(vec![item]),
        }
    }
    lines.truncate(max_rows);
    let mut shown: usize = lines.iter().map(Vec::len).sum();
    if let Some(line) = lines.last_mut() {
        while !line.is_empty()
            && shown < listeners.len()
            && line_width(line) + 3 + text_width(&more(listeners.len() - shown, room)) > room
        {
            line.pop();
            shown -= 1;
        }
    }
    let last = lines.len();
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            let name = if index == 0 { "Listening" } else { "" };
            if line.is_empty() {
                return count_row(cols, name, listeners.len() - shown);
            }
            let mut row = Row::new(cols);
            label(&mut row, name);
            for (at, (kind, address)) in line.iter().enumerate() {
                if at > 0 {
                    row.paint(LINE);
                    row.text(SEPARATOR);
                }
                row.paint(MUTED);
                row.text(&format!("{kind} "));
                row.plain();
                row.text(&clipped(address, room.saturating_sub(text_width(kind) + 1)));
            }
            if index + 1 == last && shown < listeners.len() {
                row.paint(MUTED);
                row.text(&format!("   {}", more(listeners.len() - shown, room)));
            }
            row.finish()
        })
        .collect()
}

/// A row under `name` that says how many rows above it left out. Under other rows, the count may
/// start where their names do rather than lose its digits.
fn count_row(cols: usize, name: &str, left: usize) -> String {
    let mut row = Row::new(cols);
    if name.is_empty() && LABEL_WIDTH + text_width(&more(left, cols)) > cols {
        row.text("  ");
    } else {
        label(&mut row, name);
    }
    row.paint(MUTED);
    row.text(&more(left, cols - row.width));
    row.finish()
}

/// `+N more`, or `+N` where that does not fit in `room` columns; an ellipsis where neither does,
/// as a count cut short reads as a smaller one.
fn more(count: usize, room: usize) -> String {
    let long = format!("+{count} more");
    let short = format!("+{count}");
    if text_width(&long) <= room {
        long
    } else if text_width(&short) <= room {
        short
    } else if room > 0 {
        "…".to_string()
    } else {
        String::new()
    }
}

/// A dot whose color says how often the upstream failed, its name, then its average reply time
/// and the share that failed, as far as they fit beside the longest name: the figures give way
/// before the names do. At most `height` rows, the last saying how many did not fit.
fn upstream_rows(cols: usize, upstreams: &[UpstreamStatReport], height: usize) -> Vec<String> {
    let count = if upstreams.len() > height {
        height.saturating_sub(1)
    } else {
        upstreams.len()
    };
    let shown = &upstreams[..count];
    let longest = shown
        .iter()
        .map(|upstream| text_width(&upstream.label))
        .max()
        .unwrap_or(0)
        .min(32);
    let room = cols.saturating_sub(LABEL_WIDTH + 2);
    let detail = [LATENCY_WIDTH + FAILED_WIDTH, LATENCY_WIDTH]
        .into_iter()
        .find(|detail| longest + detail <= room)
        .unwrap_or(0);
    let name_width = longest.min(room - detail);
    let mut rows: Vec<String> = shown
        .iter()
        .enumerate()
        .map(|(index, upstream)| {
            let mut row = Row::new(cols);
            label(&mut row, if index == 0 { "Upstream" } else { "" });
            let answered = upstream.ok + upstream.fail;
            let failed = upstream.fail as f64 / answered.max(1) as f64;
            let health = match answered {
                0 => MUTED,
                _ if failed >= FAILING => BAD,
                _ if failed >= FLAKY => WARN,
                _ => OK,
            };
            row.paint(health);
            row.text("● ");
            row.plain();
            row.text(&clipped(&upstream.label, name_width));
            if detail == 0 {
                return row.finish();
            }
            row.pad_to(LABEL_WIDTH + 2 + name_width + 2);
            let full = detail > LATENCY_WIDTH;
            match answered {
                0 if full => {
                    row.paint(MUTED);
                    row.text("no answers yet");
                }
                0 => {
                    row.paint(MUTED);
                    row.text(&format!("{:>5} ms", "-"));
                }
                _ => {
                    row.add(BOLD);
                    row.text(&format!("{:>5.0} ms", upstream.ewma_ms));
                    if full {
                        row.paint(MUTED);
                        row.text(&format!("   {} failed", percent(upstream.fail, answered)));
                    }
                }
            }
            row.finish()
        })
        .collect();
    if count < upstreams.len() && height > 0 {
        let name = if count == 0 { "Upstream" } else { "" };
        rows.push(count_row(cols, name, upstreams.len() - count));
    }
    rows
}

/// At most `width` columns, ending in an ellipsis when cut.
fn clipped(text: &str, width: usize) -> String {
    if text_width(text) <= width {
        return text.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        if used + char_width(ch) + 1 > width {
            break;
        }
        used += char_width(ch);
        out.push(ch);
    }
    if width > 0 {
        out.push('…');
    }
    out
}

fn label(row: &mut Row, name: &str) {
    row.paint(MUTED);
    row.text(&format!("  {name:<width$}", width = LABEL_WIDTH - 2));
    row.plain();
}

fn log_bar(status: &Status, view: &View, cols: usize) -> String {
    let (state, color) = match view.bottom {
        None => ("following", MUTED),
        Some(_) if view.dropped => ("paused · lines dropped", WARN),
        Some(_) => ("paused", WARN),
    };
    let state = format!(" {state} ");
    // The state keeps its place at the right; a narrow bar cuts what comes before it.
    let end = cols.saturating_sub(text_width(&state) + 2);
    let mut row = Row::new(end);
    row.paint(LINE);
    row.text("──");
    row.plain();
    row.add(BOLD);
    row.text(" Log ");
    row.paint(LINE);
    row.text("─");
    row.paint(MUTED);
    row.text(" level ");
    row.paint(ACCENT);
    row.text(&status.level.label().to_ascii_lowercase());
    row.text(" ");
    row.paint(LINE);
    row.rule_to(end);
    row.cols = cols;
    row.paint(color);
    row.text(&state);
    row.paint(LINE);
    row.rule_to(cols);
    row.finish()
}

fn footer(view: &View, cols: usize) -> String {
    let mut row = Row::bar(cols);
    if view.quit_armed.is_some() {
        row.paint(WARN);
        row.add(BOLD);
        row.text(" Press q again to quit");
    } else {
        let pause = if view.bottom.is_some() {
            "resume"
        } else {
            "pause"
        };
        for (keys, action) in [
            ("q", "quit"),
            ("p", pause),
            ("l", "level"),
            ("↑↓ PgUp PgDn", "scroll"),
            ("End", "follow"),
        ] {
            row.paint(ACCENT);
            row.add(BOLD);
            row.text(&format!(" {keys}"));
            row.plain();
            row.text(&format!(" {action}  "));
        }
    }
    row.plain();
    row.finish()
}

/// The wrapped rows that end at the view's bottom row; the oldest entry shown may lose its first
/// rows. A log shorter than the pane leaves its last rows empty.
fn log_pane(log: &Log, view: &mut View, cols: usize, pane: usize) -> Vec<String> {
    let mut rows: VecDeque<String> = VecDeque::with_capacity(pane);
    if let Some(bottom) = view.settle(log, cols, pane).filter(|_| pane > 0) {
        view.shown = Some(bottom);
        let mut seq = bottom.seq;
        if let Some(entry) = log.get(seq) {
            let mut wrapped = entry_rows(entry, cols);
            wrapped.truncate(bottom.row + 1);
            rows.extend(wrapped);
        }
        while rows.len() < pane && seq > log.first {
            seq -= 1;
            let Some(entry) = log.get(seq) else { break };
            for row in entry_rows(entry, cols).into_iter().rev() {
                rows.push_front(row);
            }
        }
        let excess = rows.len().saturating_sub(pane);
        rows.drain(..excess);
    }
    let mut rows = Vec::from(rows);
    rows.resize(pane, " ".repeat(cols));
    rows
}

/// The event in the accent color, the message plain and the fields dimmed. Continued rows line up
/// under the event.
fn entry_rows(entry: &Entry, cols: usize) -> Vec<String> {
    let (tag, color) = match entry.level {
        Some(Level::Error) => ("ERROR", BAD),
        Some(Level::Warn) => ("WARN ", WARN),
        Some(Level::Info) => ("INFO ", OK),
        Some(Level::Debug) => ("DEBUG", MUTED),
        Some(Level::Trace) => ("TRACE", MUTED),
        None => ("     ", ""),
    };
    let mut flow = Flow {
        rows: Vec::new(),
        row: Row::new(cols),
        cols,
        indent: if cols >= 40 { 15 } else { 0 },
    };
    flow.row.paint(MUTED);
    flow.row.text(&entry.time);
    flow.row.text(" ");
    flow.row.paint(color);
    flow.row.text(tag);
    flow.row.text(" ");
    let message = if entry.level.is_some() { "" } else { ACCENT };
    for (index, (part, style)) in [
        (&entry.event, ACCENT),
        (&entry.message, message),
        (&entry.fields, MUTED),
    ]
    .into_iter()
    .filter(|(part, _)| !part.is_empty())
    .enumerate()
    {
        if index > 0 {
            flow.write("  ", "");
        }
        flow.write(part, style);
    }
    flow.rows.push(flow.row.finish());
    flow.rows
}

/// Text that continues on a new row, indented, when it reaches the right edge. Words move to the
/// next row whole unless they are longer than a row.
struct Flow {
    rows: Vec<String>,
    row: Row,
    cols: usize,
    indent: usize,
}

impl Flow {
    fn write(&mut self, text: &str, style: &'static str) {
        self.row.paint(style);
        for word in text.split_inclusive(BREAKS) {
            let width = text_width(word.trim_end_matches(BREAKS));
            if self.row.width > self.indent
                && self.row.width + width > self.cols
                && width <= self.cols - self.indent
            {
                self.wrap(style);
            }
            for ch in word.chars() {
                if !self.row.fits(ch) {
                    // A break too wide for what is left still ends the row, or the next word
                    // would run into this one.
                    if BREAKS.contains(&ch) {
                        self.row.pad_to(self.cols);
                        continue;
                    }
                    self.wrap(style);
                }
                self.row.push(ch);
            }
        }
    }

    fn wrap(&mut self, style: &'static str) {
        let full = std::mem::replace(&mut self.row, Row::new(self.cols));
        self.rows.push(full.finish());
        self.row.text(&" ".repeat(self.indent));
        self.row.paint(style);
    }
}

fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "-".to_string();
    }
    format!("{:.1}%", part as f64 * 100.0 / whole as f64)
}

/// With a comma every three digits.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn usage_text(usage: Usage) -> String {
    let cpu = usage.cpu_pct.map(|pct| format!("cpu {pct:.1}%"));
    let memory = usage
        .resident
        .map(|bytes| format!("mem {}", binary_size(bytes)));
    cpu.into_iter()
        .chain(memory)
        .collect::<Vec<_>>()
        .join(" · ")
}

fn binary_size(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    let mib = bytes as f64 / MIB;
    if mib < 1024.0 {
        format!("{mib:.0} MiB")
    } else {
        format!("{:.1} GiB", mib / 1024.0)
    }
}

/// The smaller unit keeps two digits, so the width grows only with the larger one and what the
/// title fits beside it stays put.
fn uptime(duration: Duration) -> String {
    let seconds = duration.as_secs();
    match seconds {
        0..=59 => format!("{seconds}s"),
        60..=3599 => format!("{}m {:02}s", seconds / 60, seconds % 60),
        3600..=86_399 => format!("{}h {:02}m", seconds / 3600, seconds % 3600 / 60),
        _ => format!("{}d {:02}h", seconds / 86_400, seconds % 86_400 / 3600),
    }
}

/// One screen row: text cut at the width, then padded to it. Each style starts over from the
/// row's base, so a bar keeps its background.
struct Row {
    out: String,
    width: usize,
    cols: usize,
    base: &'static str,
}

impl Row {
    fn new(cols: usize) -> Self {
        Self {
            out: String::with_capacity(cols + 64),
            width: 0,
            cols,
            base: "",
        }
    }

    fn bar(cols: usize) -> Self {
        let mut row = Self::new(cols);
        row.base = BAR;
        row.plain();
        row
    }

    fn fits(&self, ch: char) -> bool {
        self.width + char_width(ch) <= self.cols
    }

    fn push(&mut self, ch: char) {
        if self.fits(ch) {
            self.width += char_width(ch);
            self.out.push(ch);
        }
    }

    fn text(&mut self, text: &str) {
        for ch in text.chars() {
            self.push(ch);
        }
    }

    /// Replaces the style.
    fn paint(&mut self, sgr: &str) {
        self.out.push_str(RESET);
        self.out.push_str(self.base);
        self.out.push_str(sgr);
    }

    /// Adds to the style.
    fn add(&mut self, sgr: &str) {
        self.out.push_str(sgr);
    }

    fn plain(&mut self) {
        self.paint("");
    }

    fn pad_to(&mut self, column: usize) {
        while self.width < column.min(self.cols) {
            self.push(' ');
        }
    }

    fn rule_to(&mut self, column: usize) {
        while self.width < column.min(self.cols) {
            self.push('─');
        }
    }

    fn finish(mut self) -> String {
        self.pad_to(self.cols);
        self.out.push_str(RESET);
        self.out
    }
}

#[cfg(test)]
#[path = "../../tests/unit/tui/view.rs"]
mod tests;
