use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

pub fn cores() -> usize {
    thread::available_parallelism().map_or(1, usize::from)
}

/// `per_thread` items take as long as starting a thread does.
pub fn map<R: Send>(count: usize, per_thread: usize, work: impl Fn(usize) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let share = || {
        std::iter::from_fn(|| Some(next.fetch_add(1, Ordering::Relaxed)))
            .take_while(|&at| at < count)
            .map(|at| (at, work(at)))
            .collect::<Vec<_>>()
    };
    let useful = count / per_thread;
    let threads = if useful > 1 { useful.min(cores()) } else { 1 };
    let mut done = thread::scope(|scope| {
        let helpers: Vec<_> = (1..threads)
            .map_while(|_| {
                thread::Builder::new()
                    .name("parallel".into())
                    .spawn_scoped(scope, share)
                    .ok()
            })
            .collect();
        let mut done = share();
        for helper in helpers {
            match helper.join() {
                Ok(part) => done.extend(part),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        done
    });
    done.sort_unstable_by_key(|(at, _)| *at);
    done.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
#[path = "../tests/unit/parallel.rs"]
mod tests;
