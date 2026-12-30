//! A generation serving in its own thread, and the query handler a generation builds, for tests.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::signal::Signal;
use onetdns_core::{MutexExt, SnapshotCell};

use super::{control_proxy_policy, hot_apply, serve, Generation, Parts, ServeShared, StartFile};
use crate::error::BoxResult;
use crate::transport::doh::DashboardAt;
use crate::zones::ZoneState;

pub(super) fn control_request(addr: SocketAddr, method: &str, path: &str, body: &str) -> String {
    use std::io::{Read, Write};
    let content_type = match path {
        "/v1/config/apply" | "/v1/config/diff" | "/v1/config/validate" => "application/toml",
        _ => "application/json",
    };
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer hot-apply-test-token-0123456789\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

/// Dropping it stops the generation and waits for it, so its files are closed even when an
/// assertion failed. A generation that reloads leaves its dashboard to the next one; with none
/// following, dropping closes it, as the generation loop does.
pub(super) struct Running {
    shared: ServeShared,
    ready: Arc<AtomicBool>,
    stop: Arc<Signal>,
    thread: Option<JoinHandle<BoxResult<bool>>>,
}

impl Running {
    /// Does not wait for the generation to be ready.
    pub(super) fn start(
        cfg: Config,
        file: Option<StartFile>,
        path: Option<PathBuf>,
        shared: ServeShared,
    ) -> Self {
        let ready = Arc::new(AtomicBool::new(false));
        let stop = Arc::<Signal>::default();
        let thread = {
            let (shared, ready, stop) = (shared.clone(), ready.clone(), stop.clone());
            std::thread::spawn(move || {
                serve(
                    cfg,
                    file,
                    path,
                    shared,
                    Some(stop),
                    Some(Box::new(move || ready.store(true, Ordering::SeqCst))),
                )
            })
        };
        Self {
            shared,
            ready,
            stop,
            thread: Some(thread),
        }
    }

    /// Returns once the generation is ready; panics with its error if it ended first.
    pub(super) fn serving(
        cfg: Config,
        file: Option<StartFile>,
        path: Option<PathBuf>,
        shared: ServeShared,
    ) -> Self {
        let running = Self::start(cfg, file, path, shared);
        crate::testing::wait_until("the generation did not start", || {
            running.is_ready() || running.is_finished()
        });
        if !running.is_ready() {
            panic!(
                "the generation ended before it was ready: {:?}",
                running.join().err()
            );
        }
        running
    }

    pub(super) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    pub(super) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Asks the generation to stop without waiting for it.
    pub(super) fn ask_to_stop(&self) {
        self.stop.raise();
    }

    /// Stops the generation and returns what `serve` returned.
    pub(super) fn stop(self) -> BoxResult<bool> {
        self.ask_to_stop();
        self.join()
    }

    /// Waits for the generation to end and returns what `serve` returned.
    pub(super) fn join(mut self) -> BoxResult<bool> {
        let thread = self.thread.take().expect("joined once");
        thread.join().expect("the generation panicked")
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.ask_to_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.shared.control.close();
    }
}

/// The query handler a generation builds from its config, without the listeners and the management
/// API. Dropping it stops the threads its parts started.
pub(crate) struct QueryHandler {
    server: Arc<crate::native::NativeServer>,
    parts: Parts,
    generation: Generation,
    shared: ServeShared,
}

impl QueryHandler {
    pub(crate) fn build(cfg: Config) -> Self {
        let shared = ServeShared::default();
        let mut generation = Generation::new(cfg, None, None, &shared, None);
        let parts = generation
            .start_parts(&shared)
            .expect("the parts of the generation start");
        let server = generation
            .start_native(&parts)
            .expect("the query handler builds");
        Self {
            server,
            parts,
            generation,
            shared,
        }
    }

    /// Starts the management API too. What the DoH listener on `addr` serves of it.
    pub(crate) fn dashboard_at(&mut self, addr: SocketAddr) -> DashboardAt {
        let control = self.generation.start_control(&self.shared, &self.parts);
        control
            .expect("the management API starts")
            .dashboard
            .at(addr)
    }

    pub(crate) fn server(&self) -> &crate::native::NativeServer {
        &self.server
    }

    pub(super) fn zones(&self) -> &ZoneState {
        &self.parts.zones
    }

    /// Whether the management API has upstream counts to show.
    pub(super) fn counts_upstreams(&self) -> bool {
        self.generation.slots.forward_stats.lock_recover().is_some()
    }

    pub(super) fn upstream_stats(&self) -> Option<onetdns_forward::ForwardStats> {
        self.generation.slots.forward_stats.lock_recover().clone()
    }

    /// Hot applies `next`, with `rebind` where the management API reopens its listener. Returns
    /// whether that was possible without a restart.
    pub(super) fn apply(
        &self,
        next: &Config,
        rebind: impl Fn(&ZoneState) -> Result<(), String> + Send + Sync + 'static,
    ) -> Result<bool, String> {
        let zones = self.parts.zones.clone();
        *self.generation.restarts.control.lock_recover() =
            Some(Arc::new(move |_: &Config| rebind(&zones)));
        let proxy = Arc::new(SnapshotCell::from_pointee(control_proxy_policy(next)));
        let appliers = hot_apply::build(self.generation.hot_apply_deps(&self.parts, proxy));
        (appliers.wait)(next, &[]).map(|(applied, _)| applied)
    }
}
