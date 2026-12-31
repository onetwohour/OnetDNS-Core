use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::udp::DRAIN_LIMIT;

use super::{roles, worker, worker_batch_size, Fallbacks, Shared};
use crate::{sys, Handler};

#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Zero derives the count from the cores.
    pub workers: usize,

    pub pin_cores: bool,

    /// Only meaningful on Unix.
    pub reactor: bool,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            workers: 0,
            pin_cores: true,
            reactor: false,
        }
    }
}

pub struct UdpServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    queues: Vec<Arc<Fallbacks>>,
    shared: Arc<Shared>,
    sockets: Vec<UdpSocket>,
}

impl UdpServer {
    /// Every socket gets a worker: a reuseport group sends datagrams to unread ones too.
    pub fn serve<H: Handler>(
        sockets: Vec<UdpSocket>,
        handler: &Arc<H>,
        cfg: &UdpConfig,
    ) -> io::Result<Self> {
        let workers = sys::worker_count(cfg.workers).max(sockets.len());
        let handles = sys::fan_out_udp(&sockets, workers)?;
        let addr = handles[0].local_addr()?;
        let shared = Arc::default();
        let (roles, queues) = roles(handles, sockets.len(), cfg.reactor, handler, &shared)?;
        let mut server = Self {
            addr,
            shutdown: Arc::default(),
            threads: Vec::with_capacity(workers),
            queues,
            shared,
            sockets,
        };
        let batch_size = worker_batch_size(workers);
        for (i, role) in roles.into_iter().enumerate() {
            let handler = handler.clone();
            let shutdown = server.shutdown.clone();
            let queue = server.queues[i % server.queues.len()].clone();
            let pin = cfg.pin_cores;
            let builder = std::thread::Builder::new().name(format!("onetdns-udp-{i}"));
            // On an error the drop of `server` joins the workers started before.
            server.threads.push(builder.spawn(move || {
                if pin {
                    sys::pin_to_core(i);
                }
                worker(handler, shutdown, batch_size, role, queue);
            })?);
        }
        Ok(server)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn sockets(&self) -> io::Result<Vec<UdpSocket>> {
        self.sockets.iter().map(UdpSocket::try_clone).collect()
    }

    pub fn wake(&self) {
        if cfg!(unix) {
            let _ = self.shared.receivers.wake(self.addr);
        }
    }

    /// Does not wait, so the waits of servers stopped together overlap.
    pub fn signal_stop(&mut self) {
        self.shared
            .drain_until
            .get_or_init(|| Instant::now() + DRAIN_LIMIT);
        if self.shutdown.swap(true, Ordering::SeqCst) {
            return;
        }
        for queue in &self.queues {
            queue.wake();
        }
        // `stop_reading` wakes them again until none is left, and reports a failure.
        let _ = self.shared.receivers.wake(self.addr);
    }

    pub fn stop_reading(&mut self) {
        self.signal_stop();
        let until = self.shared.drain_until.get().copied();
        let until = until.unwrap_or_else(Instant::now);
        if let Err(error) = self.shared.receivers.wake_all(self.addr, until) {
            onetdns_core::error!(event = "server.udp_wake_failed", addr = %self.addr, %error, "Could not open the socket used to wake UDP workers; each one stops once it receives its next query");
        }
        let mut panicked = joined_by(std::mem::take(&mut self.threads), until);
        for queue in self.queues.drain(..) {
            panicked += queue.close(Some(until));
            queue.work().release();
        }
        if panicked > 0 {
            onetdns_core::error!(event = "server.worker_panicked", workers = panicked, "A query worker thread exited outside a request boundary; running with that many fewer threads meanwhile");
        }
        self.sockets.clear();
    }
}

impl Drop for UdpServer {
    fn drop(&mut self) {
        self.stop_reading();
    }
}

fn joined_by(threads: Vec<JoinHandle<()>>, until: Instant) -> usize {
    while Instant::now() < until && !threads.iter().all(JoinHandle::is_finished) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let ended = threads.into_iter().filter(JoinHandle::is_finished);
    ended.map(JoinHandle::join).filter(Result::is_err).count()
}

#[cfg(test)]
#[path = "../../tests/unit/udp/server.rs"]
mod tests;
