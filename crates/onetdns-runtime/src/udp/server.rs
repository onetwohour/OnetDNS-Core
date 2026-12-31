use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::udp::DRAIN_LIMIT;

#[cfg(unix)]
use super::lane;
use super::{batch_size, fallbacks, readers, Fallbacks, Reader, Shared};
use crate::{sys, Handler};

#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Zero derives it from the cores.
    pub workers: usize,

    pub pin_cores: bool,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            workers: 0,
            pin_cores: true,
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
    pub fn serve<H: Handler>(
        sockets: Vec<UdpSocket>,
        handler: &Arc<H>,
        cfg: &UdpConfig,
    ) -> io::Result<Self> {
        let readers = readers(sockets.len(), cfg.workers);
        let handles = sys::fan_out_udp(&sockets, readers)?;
        let share = readers.div_ceil(sockets.len());
        let batch_size = batch_size(readers);
        let mut server = Self {
            addr: handles[0].local_addr()?,
            shutdown: Arc::default(),
            threads: Vec::with_capacity(readers),
            queues: Vec::with_capacity(readers),
            shared: Arc::default(),
            sockets,
        };
        for (i, sock) in handles.into_iter().enumerate() {
            #[cfg(unix)]
            let post = lane::Post::new(&sock)?;
            let queue = fallbacks(sock, share, handler.clone(), server.shared.clone())?;
            server.queues.push(queue.clone());
            let handler = handler.clone();
            let shutdown = server.shutdown.clone();
            let pin = cfg.pin_cores;
            let builder = std::thread::Builder::new().name(format!("onetdns-udp-{i}"));
            // On an error the drop of `server` joins the readers started before.
            server.threads.push(builder.spawn(move || {
                if pin {
                    sys::pin_to_core(i);
                }
                let reader = Reader {
                    handler: &*handler,
                    shutdown: &shutdown,
                    fallbacks: &queue,
                    batch_size,
                };
                #[cfg(unix)]
                lane::serve(&reader, post);
                #[cfg(not(unix))]
                while reader.read() {}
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
