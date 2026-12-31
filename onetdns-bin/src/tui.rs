mod term;
mod view;
mod width;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use onetdns_config::{BackendKind, Config, Mode};
use onetdns_core::signal::Signal;
use onetdns_core::{MutexExt, SnapshotCell};

const TICK: Duration = Duration::from_millis(200);

/// Drawing happens under this lock, so `leave` never cuts into a frame.
static ACTIVE: Mutex<Option<term::Saved>> = Mutex::new(None);
static CAPTURED: AtomicBool = AtomicBool::new(false);
static LOG: Mutex<view::Log> = Mutex::new(view::Log::new());
/// Printed after the terminal is restored, or they would vanish with the console.
static PANICS: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[derive(Clone)]
pub(crate) struct Generation {
    pub(crate) cfg: Arc<SnapshotCell<Config>>,
    pub(crate) ready: Arc<AtomicBool>,
    pub(crate) listeners: Arc<Mutex<Vec<(&'static str, String, String)>>>,
    pub(crate) upstreams: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
}

pub(crate) type GenerationSlot = Arc<Mutex<Option<Generation>>>;
pub(crate) type MetricsSlot =
    Arc<Mutex<Option<(onetdns_control::Recorder, onetdns_control::Stats)>>>;

pub(crate) fn wanted() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal()
        && !onetdns_core::log::json_format()
        && term::usable()
}

pub(crate) struct Session(());

impl Drop for Session {
    fn drop(&mut self) {
        DONE.store(true, Ordering::Release);
        let drawer = DRAWER.lock_recover().take();
        if let Some(Drawer::Running(thread)) = drawer {
            let _ = thread.join();
        }
        leave();
    }
}

enum Drawer {
    Waiting(Feed, Arc<Signal>, Option<Wait>),
    Running(JoinHandle<()>),
}

pub(crate) type Wait = Box<dyn FnOnce(Option<&AtomicBool>) -> bool + Send>;

static DRAWER: Mutex<Option<Drawer>> = Mutex::new(None);
static DONE: AtomicBool = AtomicBool::new(false);

/// Draws nothing until `start_drawing`. With `wait`, switches once that returns.
pub(crate) fn start(
    metrics: MetricsSlot,
    generation: GenerationSlot,
    stop: Arc<Signal>,
    wait: Option<Wait>,
) -> Option<Session> {
    if !wanted() {
        return None;
    }
    if wait.is_none() {
        let saved = term::enter()?;
        *ACTIVE.lock_recover() = Some(saved);
    }
    install_panic_hook();
    onetdns_core::log::set_sink(Some(Box::new(|record| {
        LOG.lock_recover().push(
            Some(record.level),
            clock(),
            record.event,
            record.message,
            record.fields,
        );
    })));
    CAPTURED.store(true, Ordering::Release);
    DONE.store(false, Ordering::Release);
    let feed = Feed {
        metrics,
        generation,
        started: Instant::now(),
        rate: Rate::default(),
        usage: Usage::default(),
    };
    *DRAWER.lock_recover() = Some(Drawer::Waiting(feed, stop, wait));
    Some(Session(()))
}

/// After privileges are dropped: Linux refuses that while another thread runs.
pub(crate) fn start_drawing() {
    let mut drawer = DRAWER.lock_recover();
    if !matches!(*drawer, Some(Drawer::Waiting(..))) {
        return;
    }
    let Some(Drawer::Waiting(feed, stop, wait)) = drawer.take() else {
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("console".to_string())
        .spawn(move || {
            if let Some(wait) = wait {
                if !wait(Some(&DONE)) || !enter_late() {
                    return;
                }
            }
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| draw_until(feed, &stop)))
                .is_err()
            {
                leave();
            }
        });
    match spawned {
        Ok(thread) => *drawer = Some(Drawer::Running(thread)),
        Err(error) => {
            drop(drawer);
            leave();
            onetdns_core::warn!(event = "console.start_failed", %error, "Could not start the console screen; printing the log instead");
        }
    }
}

/// Session::drop joins this thread first, so the terminal entered here is restored.
fn enter_late() -> bool {
    match term::enter() {
        Some(saved) => {
            *ACTIVE.lock_recover() = Some(saved);
            true
        }
        None => {
            leave();
            onetdns_core::warn!(
                event = "console.start_failed",
                "Could not switch the terminal to the console screen; printing the log instead"
            );
            false
        }
    }
}

/// Call before exec or exit, which skip destructors.
pub(crate) fn leave() {
    let mut active = ACTIVE.lock_recover();
    let entered = match active.take() {
        Some(saved) => {
            saved.restore();
            true
        }
        None => false,
    };
    if CAPTURED.swap(false, Ordering::AcqRel) {
        onetdns_core::log::set_sink(None);
        if !entered {
            for line in LOG.lock_recover().lines() {
                eprintln!("{line}");
            }
        }
    }
    drop(active);
    for text in std::mem::take(&mut *PANICS.lock_recover()) {
        eprintln!("{text}");
    }
}

pub(crate) fn showing() -> bool {
    CAPTURED.load(Ordering::Acquire)
}

pub(crate) fn print_block(lines: &[String]) {
    if CAPTURED.load(Ordering::Acquire) {
        let mut log = LOG.lock_recover();
        for line in lines {
            log.push(None, clock(), "", line, "");
        }
        return;
    }
    println!();
    for line in lines {
        println!("  {line}");
    }
    println!();
}

/// A killed child leaves the terminal as its console set it.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) struct ChildConsole(term::Saved);

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl ChildConsole {
    pub(crate) fn capture() -> Option<Self> {
        wanted().then(term::Saved::capture).flatten().map(Self)
    }

    pub(crate) fn child_exited(&self, status: std::process::ExitStatus) {
        #[cfg(unix)]
        let killed = std::os::unix::process::ExitStatusExt::signal(&status).is_some();
        // One that is ended exits with the code its killer chose.
        #[cfg(windows)]
        let killed = !matches!(
            status.code(),
            Some(0 | crate::update::launch::UPDATE_EXIT_CODE)
        );
        if killed {
            self.0.restore();
        }
    }

    /// The terminal may already be in the console's state then.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn encode(&self) -> String {
        onetdns_core::to_hex(&self.0.to_bytes())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn decode(text: &str) -> Option<Self> {
        term::Saved::from_bytes(&onetdns_core::from_hex(text)?).map(Self)
    }
}

fn clock() -> String {
    let (hour, minute, second) = crate::os::localtime::local_clock(SystemTime::now());
    format!("{hour:02}:{minute:02}:{second:02}")
}

fn install_panic_hook() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let active = match ACTIVE.try_lock() {
                Ok(saved) => saved.is_some(),
                Err(TryLockError::Poisoned(saved)) => saved.into_inner().is_some(),
                // Held while a frame is drawn, so the console is up.
                Err(TryLockError::WouldBlock) => true,
            };
            if !active {
                previous(info);
                return;
            }
            if onetdns_core::isolation::panic_is_contained() {
                return;
            }
            let thread = std::thread::current();
            let text = format!(
                "thread '{}' {}",
                thread.name().unwrap_or("unnamed"),
                info.to_string().replace('\n', " ")
            );
            // The panicking thread may hold the log lock.
            if let Ok(mut log) = LOG.try_lock() {
                log.push(
                    Some(onetdns_core::log::Level::Error),
                    clock(),
                    "",
                    &text,
                    "",
                );
            }
            PANICS.lock_recover().push(text);
        }));
    });
}

/// Ctrl+C also reaches a supervisor parent, which would otherwise start this again.
fn quit(stop: &Signal) {
    stop.raise();
    #[cfg(unix)]
    {
        // SAFETY: sends a signal; no memory is involved.
        unsafe {
            libc::kill(0, libc::SIGINT);
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GenerateConsoleCtrlEvent(event: u32, process_group: u32) -> i32;
        }
        const CTRL_C_EVENT: u32 = 0;
        // SAFETY: takes no pointers; group 0 is every process on this console.
        unsafe {
            GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        }
    }
}

fn draw_until(mut feed: Feed, stop: &Signal) {
    let mut view = view::View::default();
    let mut keyboard = term::Keyboard::default();
    let mut shown: Vec<String> = Vec::new();
    let mut shown_size = (0, 0);
    let mut keys = Vec::new();
    while !DONE.load(Ordering::Acquire) {
        keyboard.read(TICK, &mut keys);
        let now = Instant::now();
        for key in keys.drain(..) {
            match view.key(key, onetdns_core::log::level(), now) {
                view::Action::None => {}
                view::Action::Quit => quit(stop),
                view::Action::SetLevel(level) => onetdns_core::log::set_level(level),
            }
        }
        view.expire(now);

        let status = feed.status();
        let size = term::size();
        let frame = view::render(&status, &LOG.lock_recover(), &mut view, size.0, size.1);

        let active = ACTIVE.lock_recover();
        if active.is_none() {
            return;
        }
        let mut out = String::new();
        if size != shown_size {
            out.push_str("\x1b[2J");
            shown.clear();
            shown_size = size;
        }
        out.push_str(&changes(&frame, &shown));
        if !out.is_empty() {
            term::write(&out);
        }
        drop(active);
        shown = frame;
    }
}

/// Each on a cleared line, as a terminal may draw a row narrower than counted.
fn changes(frame: &[String], shown: &[String]) -> String {
    let mut out = String::new();
    for (index, row) in frame.iter().enumerate() {
        if shown.get(index) != Some(row) {
            let _ = write!(out, "\x1b[{};1H\x1b[2K{row}", index + 1);
        }
    }
    out
}

fn dashboard_url(cfg: &Config) -> Option<String> {
    cfg.control_listen
        .map(|addr| format!("http://{addr}/"))
        .or_else(|| {
            cfg.control_listen_https
                .map(|addr| format!("https://{addr}/"))
        })
}

struct Feed {
    metrics: MetricsSlot,
    generation: GenerationSlot,
    started: Instant,
    rate: Rate,
    usage: Usage,
}

/// CPU is a share of one core, so several busy cores go over 100%.
#[derive(Default)]
struct Usage {
    last: Option<(Instant, Option<Duration>)>,
    shown: view::Usage,
}

impl Usage {
    fn sample(&mut self) -> view::Usage {
        let now = Instant::now();
        if let Some((at, _)) = self.last {
            if now.duration_since(at) < Duration::from_secs(1) {
                return self.shown;
            }
        }
        let cpu = own_cpu_time();
        let cpu_pct = match (self.last, cpu) {
            (Some((at, Some(before))), Some(cpu)) => Some(
                cpu.saturating_sub(before).as_secs_f64() * 100.0
                    / now.duration_since(at).as_secs_f64(),
            ),
            _ => None,
        };
        self.last = Some((now, cpu));
        self.shown = view::Usage {
            cpu_pct,
            resident: own_resident_memory(),
        };
        self.shown
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn own_cpu_time() -> Option<Duration> {
    crate::supervisor::own_cpu_time()
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn own_resident_memory() -> Option<u64> {
    crate::supervisor::own_memory().map(|(_, used)| used)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn own_cpu_time() -> Option<Duration> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn own_resident_memory() -> Option<u64> {
    None
}

#[derive(Default)]
struct Rate {
    last: Option<(Instant, u64)>,
    /// Oldest first.
    recent: VecDeque<f64>,
}

impl Rate {
    fn sample(&mut self, total: u64) -> Option<f64> {
        let now = Instant::now();
        match self.last {
            Some((at, before)) => {
                let elapsed = now.duration_since(at).as_secs_f64();
                if elapsed >= 1.0 {
                    if self.recent.len() == view::RATE_HISTORY {
                        self.recent.pop_front();
                    }
                    self.recent
                        .push_back(total.saturating_sub(before) as f64 / elapsed);
                    self.last = Some((now, total));
                }
            }
            None => self.last = Some((now, total)),
        }
        self.recent.back().copied()
    }
}

impl Feed {
    fn status(&mut self) -> view::Status {
        let metrics = self
            .metrics
            .lock_recover()
            .as_ref()
            .map(|(recorder, _)| recorder.metrics().clone());
        let traffic = metrics.map(|metrics| {
            let snapshot = metrics.snapshot();
            view::Traffic {
                per_second: self.rate.sample(snapshot.total),
                recent: self.rate.recent.iter().copied().collect(),
                total: snapshot.total,
                blocked: snapshot.blocked,
                cache_hit_pct: snapshot.cache_hit_pct(),
                latency_ms: snapshot.avg_latency_ms(),
            }
        });
        let generation = self.generation.lock_recover().clone();
        let (serving, dashboard, listeners, upstreams) = match &generation {
            Some(generation) => {
                let cfg = generation.cfg.load();
                (
                    generation.ready.load(Ordering::Acquire).then_some((
                        match cfg.mode {
                            Mode::Personal => "personal",
                            Mode::Public => "public",
                        },
                        match cfg.backend {
                            BackendKind::Forward => "forward",
                            BackendKind::Recurse => "recurse",
                            BackendKind::Split => "split",
                        },
                    )),
                    dashboard_url(&cfg),
                    generation
                        .listeners
                        .lock_recover()
                        .iter()
                        .map(|(kind, _, bound)| (*kind, bound.clone()))
                        .collect(),
                    generation
                        .upstreams
                        .lock_recover()
                        .as_ref()
                        .map(|stats| stats.snapshot())
                        .unwrap_or_default(),
                )
            }
            None => (None, None, Vec::new(), Vec::new()),
        };
        view::Status {
            version: crate::update::VERSION,
            serving,
            uptime: self.started.elapsed(),
            usage: self.usage.sample(),
            traffic,
            dashboard,
            listeners,
            upstreams,
            level: onetdns_core::log::level(),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/tui.rs"]
mod tests;
