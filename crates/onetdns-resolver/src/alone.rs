use std::future::Future;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use onetdns_core::isolation::catch_request;
use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::poll::Poller;
use onetdns_core::workers::{Closures, Pool};
use onetdns_runtime::Now;

use crate::net::{Aside, LaneNet};

/// Blocks the calling thread, so never for a lane: what it waits for may be its own work.
pub struct Alone<'n, 'p, T> {
    net: Rc<LaneNet<'p>>,
    tasks: Vec<Option<Task<'n, T>>>,
}

type Task<'n, T> = Aside<'n, Option<T>>;

impl<'n, 'p: 'n, T: 'n> Alone<'n, 'p, T> {
    pub fn new(net: &Rc<LaneNet<'p>>) -> Self {
        Self {
            net: net.clone(),
            tasks: Vec::new(),
        }
    }

    pub fn ask(&mut self, query: impl Future<Output = T> + 'n) {
        self.start(Box::pin(async move { Some(query.await) }));
    }

    fn start(&mut self, task: Task<'n, T>) {
        self.net.wake(self.tasks.len());
        self.tasks.push(Some(task));
    }

    pub fn next(&mut self, until: Option<Instant>) -> Option<T> {
        let net = self.net.clone();
        let mut ready = Vec::new();
        loop {
            while let Some(slot) = net.next_woken() {
                if let Some(answer) = self.resume(slot) {
                    return Some(answer);
                }
            }
            if let Some(renewal) = net.next_renewal() {
                let renewed = renewal.run(net.clone());
                self.start(Box::pin(async move {
                    renewed.await;
                    None
                }));
                continue;
            }
            if net.send() {
                continue;
            }
            let now = Instant::now();
            let late = until.is_some_and(|until| now >= until);
            if late || self.tasks.iter().all(Option::is_none) {
                return None;
            }
            let wake = net.next_wake().into_iter().chain(until).min();
            let patience = wake.map(|wake| wake.saturating_duration_since(now));
            if net.poller().wait(&mut ready, patience).is_err() {
                std::thread::sleep(ACCEPT_RETRY);
            }
            net.advance(&ready, Now::read());
        }
    }

    fn resume(&mut self, slot: usize) -> Option<T> {
        let task = self.tasks.get_mut(slot)?;
        let work = task.as_mut()?.as_mut();
        let polled = catch_request(|| work.poll(&mut Context::from_waker(Waker::noop())));
        let answer = match polled {
            Ok(Poll::Pending) => return None,
            Ok(Poll::Ready(answer)) => answer,
            Err(_) => None,
        };
        *task = None;
        self.net.end(slot);
        answer
    }
}

pub fn alone<T>(
    blocking: &Arc<Pool<Closures>>,
    query: impl AsyncFnOnce(&Rc<LaneNet<'_>>) -> T,
) -> io::Result<T> {
    let poller = Poller::new()?;
    let net = Rc::new(LaneNet::new(&poller, blocking));
    let mut asked = Alone::new(&net);
    asked.ask(query(&net));
    let answer = asked.next(None);
    answer.ok_or_else(|| io::Error::other("the query was lost"))
}

#[cfg(test)]
#[path = "../tests/unit/alone.rs"]
mod tests;
