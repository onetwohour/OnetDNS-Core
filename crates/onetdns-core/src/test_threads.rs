use std::sync::mpsc;
use std::thread::{Scope, ScopedJoinHandle};
use std::time::{Duration, Instant};

pub struct Watched<'scope, T> {
    pub thread: ScopedJoinHandle<'scope, T>,
    task: Task,
}

pub fn spawn<'scope, T: Send + 'scope>(
    scope: &'scope Scope<'scope, '_>,
    work: impl FnOnce() -> T + Send + 'scope,
) -> Watched<'scope, T> {
    let (tell, told) = mpsc::channel();
    let thread = scope.spawn(move || {
        tell.send(Task::current()).unwrap();
        work()
    });
    let task = told.recv().unwrap();
    Watched { thread, task }
}

impl<T> Watched<'_, T> {
    /// Whether the thread goes to sleep, again after an earlier call, before it ends.
    pub fn sleeps(&mut self) -> bool {
        let until = Instant::now() + Duration::from_secs(60);
        while !self.thread.is_finished() {
            if self.task.fell_asleep() {
                return !self.thread.is_finished();
            }
            assert!(Instant::now() < until, "the thread neither sleeps nor ends");
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }
}

#[cfg(target_os = "linux")]
struct Task {
    status: std::path::PathBuf,
    sleeps: u64,
}

#[cfg(target_os = "linux")]
impl Task {
    fn current() -> Self {
        let task = std::fs::canonicalize("/proc/thread-self").unwrap();
        let status = task.join("status");
        let (_, sleeps) = Self::read(&status).unwrap();
        Self { status, sleeps }
    }

    fn fell_asleep(&mut self) -> bool {
        match Self::read(&self.status) {
            Some((true, sleeps)) if sleeps > self.sleeps => {
                self.sleeps = sleeps;
                true
            }
            _ => false,
        }
    }

    fn read(status: &std::path::Path) -> Option<(bool, u64)> {
        let status = std::fs::read_to_string(status).ok()?;
        let field = |name| status.lines().find_map(|line| line.strip_prefix(name));
        let asleep = field("State:")?.trim_start().starts_with('S');
        let sleeps = field("voluntary_ctxt_switches:")?.trim().parse().ok()?;
        Some((asleep, sleeps))
    }
}

/// Only Linux tells how often a thread has slept. Elsewhere one still running by then counts.
#[cfg(not(target_os = "linux"))]
struct Task;

#[cfg(not(target_os = "linux"))]
impl Task {
    fn current() -> Self {
        Self
    }

    fn fell_asleep(&mut self) -> bool {
        std::thread::sleep(Duration::from_millis(20));
        true
    }
}

#[cfg(test)]
#[path = "../tests/unit/test_threads.rs"]
mod tests;
