use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::udp::{ring_readers, shared_read_timeout, wake_readers, DRAIN_LIMIT};

use super::{roles, worker, worker_batch_size, Fallbacks};
use crate::{sys, Handler};

#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Zero derives the count from the cores.
    pub workers: usize,

    /// Keeps cache locality but stops the scheduler from moving workers.
    pub pin_cores: bool,

    /// How often workers check for shutdown and reload: responsiveness against idle wake-ups.
    /// Windows workers do not wake on it; see `onetdns_core::udp::shared_read_timeout`.
    pub poll_interval: Duration,

    /// Only meaningful on Unix.
    pub reactor: bool,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            workers: 0,
            pin_cores: true,
            poll_interval: Duration::from_millis(500),
            reactor: false,
        }
    }
}

/// Stops and joins its workers when dropped.
pub struct UdpServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    /// The queues of the readers, which own the spares they started.
    queues: Vec<Arc<Fallbacks>>,
    /// DRAIN_LIMIT after the stop, for every queue.
    drain_until: Arc<OnceLock<Instant>>,
    sockets: Vec<UdpSocket>,
}

impl UdpServer {
    /// Each socket gets a worker even beyond `cfg.workers`: a reuseport group keeps routing
    /// datagrams to a socket nobody reads.
    pub fn serve<H: Handler>(
        sockets: Vec<UdpSocket>,
        handler: &Arc<H>,
        cfg: &UdpConfig,
    ) -> io::Result<Self> {
        let workers = sys::worker_count(cfg.workers).max(sockets.len());
        let poll = sys::poll_interval(cfg.poll_interval);
        let handles = sys::fan_out_udp(&sockets, workers)?;
        for handle in &handles {
            handle.set_read_timeout(shared_read_timeout(poll))?;
        }
        let addr = handles[0].local_addr()?;
        let drain_until = Arc::default();
        let (roles, queues) = roles(
            handles,
            sockets.len(),
            cfg.reactor,
            poll,
            handler,
            &drain_until,
        )?;
        let mut server = Self {
            addr,
            shutdown: Arc::default(),
            threads: Vec::with_capacity(workers),
            queues,
            drain_until,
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

    /// Duplicates, which stay open after this server stops.
    pub fn sockets(&self) -> io::Result<Vec<UdpSocket>> {
        self.sockets.iter().map(UdpSocket::try_clone).collect()
    }

    /// Does not wait, so the waits of servers stopped together overlap.
    pub fn signal_stop(&mut self) {
        self.drain_until
            .get_or_init(|| Instant::now() + DRAIN_LIMIT);
        if self.shutdown.swap(true, Ordering::SeqCst) {
            return;
        }
        for queue in &self.queues {
            queue.wake();
        }
        if self.waits_for_datagrams() {
            // `stop_reading` wakes them again until none is left, and reports a failure.
            let _ = ring_readers(self.addr, self.readers());
        }
    }

    /// Returns once no worker reads the sockets. One still busy at the drain deadline finishes its
    /// query without them.
    pub fn stop_reading(&mut self) {
        self.signal_stop();
        if self.waits_for_datagrams() && wake_readers(self.addr, || self.readers()).is_err() {
            onetdns_core::error!(event = "server.udp_wake_failed", addr = %self.addr, "Could not open the socket used to wake UDP workers; shutdown waits until each worker receives its next query");
        }
        let until = self.drain_until.get().copied().unwrap_or_else(Instant::now);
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

    /// Whether the workers must be sent a datagram to stop: on Windows they read without a timeout.
    fn waits_for_datagrams(&self) -> bool {
        shared_read_timeout(Duration::ZERO).is_none()
    }

    pub(super) fn readers(&self) -> usize {
        self.queues.iter().map(|queue| queue.work().readers()).sum()
    }
}

impl Drop for UdpServer {
    fn drop(&mut self) {
        self.stop_reading();
    }
}

/// Leaves those not done by `until` to end on their own. Returns how many ended outside a
/// request boundary.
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
