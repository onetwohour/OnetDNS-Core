//! Handing a running generation over to its successor: the listening sockets, carried without
//! closing them so the queries queued on a socket are answered by whoever serves it next, the
//! channel between the two, and the order in which the successor takes over.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use onetdns_config::Config;
use onetdns_control::{PersistOpts, Recorder, Stats};
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_runtime::stream::StreamListener;
use zeroize::Zeroizing;

use super::GenerationJobs;
use crate::config::{install_restart, RestartHook, StagedRestart};
use crate::transport::{ListenerSet, TicketKeys, TlsSlots};

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod wire;

/// What a listening socket serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketRole {
    Do53,
    Dot,
    Doh,
    Doq,
    Doh3,
    Dnscrypt,
    /// The dashboard and management API, plain or HTTPS; the address tells them apart.
    Control,
}

#[derive(Debug)]
pub(crate) enum ListeningSocket {
    Udp(UdpSocket),
    Tcp(TcpListener),
}

/// Sockets that are open but not served, keyed by role and bound address, and the keys clients hold
/// on to. A listener opening an address takes its sockets and keys from here before it binds.
///
/// Port 0 never matches: the configured address then differs from the bound one, and the listener
/// binds a new socket.
#[derive(Default)]
pub(crate) struct SocketPool {
    entries: Vec<(SocketRole, SocketAddr, ListeningSocket)>,
    /// The resolver key each DNSCrypt address answered with.
    dnscrypt_keys: Vec<(SocketAddr, Zeroizing<[u8; 32]>)>,
    tickets: TicketKeys,
}

/// Leaves the keys out.
impl std::fmt::Debug for SocketPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketPool")
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}

impl SocketPool {
    pub(crate) fn put_dnscrypt_key(&mut self, addr: SocketAddr, secret: Zeroizing<[u8; 32]>) {
        self.dnscrypt_keys.push((addr, secret));
    }

    pub(crate) fn take_dnscrypt_key(&mut self, addr: SocketAddr) -> Option<Zeroizing<[u8; 32]>> {
        let at = self
            .dnscrypt_keys
            .iter()
            .position(|(bound, _)| *bound == addr)?;
        Some(self.dnscrypt_keys.swap_remove(at).1)
    }

    pub(crate) fn put_ticket_keys(&mut self, keys: TicketKeys) {
        self.tickets = keys;
    }

    pub(crate) fn take_ticket_keys(&mut self) -> TicketKeys {
        std::mem::take(&mut self.tickets)
    }

    pub(crate) fn put(&mut self, role: SocketRole, addr: SocketAddr, socket: ListeningSocket) {
        self.entries.push((role, addr, socket));
    }

    pub(crate) fn put_udp(&mut self, role: SocketRole, addr: SocketAddr, sockets: Vec<UdpSocket>) {
        let sockets = sockets.into_iter().map(ListeningSocket::Udp);
        self.entries
            .extend(sockets.map(|socket| (role, addr, socket)));
    }

    pub(crate) fn put_tcp(
        &mut self,
        role: SocketRole,
        listener: &StreamListener,
    ) -> std::io::Result<()> {
        let sockets = listener.sockets()?.into_iter();
        self.entries
            .extend(sockets.map(|socket| (role, listener.addr(), ListeningSocket::Tcp(socket))));
        Ok(())
    }

    /// Every UDP socket for `role` at `addr`; several when they form a reuseport group.
    pub(crate) fn take_udp(&mut self, role: SocketRole, addr: SocketAddr) -> Vec<UdpSocket> {
        self.take(role, addr, |socket| match socket {
            ListeningSocket::Udp(socket) => Ok(socket),
            other => Err(other),
        })
    }

    /// Every TCP socket for `role` at `addr`; several when they form a reuseport group.
    pub(crate) fn take_tcp(&mut self, role: SocketRole, addr: SocketAddr) -> Vec<TcpListener> {
        self.take(role, addr, |socket| match socket {
            ListeningSocket::Tcp(socket) => Ok(socket),
            other => Err(other),
        })
    }

    fn take<T>(
        &mut self,
        role: SocketRole,
        addr: SocketAddr,
        mut kind: impl FnMut(ListeningSocket) -> Result<T, ListeningSocket>,
    ) -> Vec<T> {
        let mut taken = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for (entry_role, entry_addr, socket) in self.entries.drain(..) {
            if entry_role != role || entry_addr != addr {
                kept.push((entry_role, entry_addr, socket));
                continue;
            }
            match kind(socket) {
                Ok(socket) => taken.push(socket),
                Err(socket) => kept.push((entry_role, entry_addr, socket)),
            }
        }
        self.entries = kept;
        taken
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Role and address of each socket, for logs.
    pub(crate) fn describe(&self) -> String {
        let mut names: Vec<String> = self
            .entries
            .iter()
            .map(|(role, addr, socket)| {
                let kind = match socket {
                    ListeningSocket::Udp(_) => "udp",
                    ListeningSocket::Tcp(_) => "tcp",
                };
                format!("{role:?}/{kind}/{addr}")
            })
            .collect();
        names.dedup();
        names.join(",")
    }
}

/// Sent by the running generation to its successor.
#[derive(Debug)]
pub(crate) enum FromPredecessor {
    /// Duplicates of the listening sockets, with the keys clients hold on to. The QUIC sockets are
    /// no longer read on this side.
    Sockets(SocketPool),
    /// Nothing that only one process may run is running on this side any more.
    Released(Carried),
}

/// What the predecessor counted, handed over once it has stopped serving.
#[derive(Debug, Default)]
pub(crate) struct Carried {
    /// `Recorder::export_state`; None when the predecessor could not export it.
    pub(crate) stats: Option<Vec<u8>>,
    /// The upstream statistics in their file format; None without a forwarding resolver.
    pub(crate) upstreams: Option<String>,
    /// `Auth::export_sessions`.
    pub(crate) sessions: Option<Vec<u8>>,
    /// `JobRegistry::export`.
    pub(crate) jobs: Option<String>,
    /// `Auth::export_password_guesses`.
    pub(crate) guesses: Option<Vec<u8>>,
}

/// Sent by the successor to the running generation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FromSuccessor {
    /// Everything is built; asks for the sockets.
    Request,
    /// Reads the sockets it was given.
    Reading,
    /// Runs everything; the predecessor may end.
    Ready,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkError {
    /// The other side dropped its end.
    Gone,
    TimedOut,
    /// The waiting side was told to stop.
    Aborted,
    /// The other side sent something this process cannot read.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Unreadable,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            LinkError::Gone => "the other process ended",
            LinkError::TimedOut => "the other process did not answer in time",
            LinkError::Aborted => "stopped while waiting",
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            LinkError::Unreadable => "the other process sent a message this one cannot read",
        })
    }
}

/// How often a wait checks whether to give up.
const LINK_POLL: Duration = Duration::from_millis(200);

/// One end of the channel between a running generation and its successor.
pub(crate) struct Link<Out, In> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    stream: wire::Stream,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    messages: std::marker::PhantomData<fn(Out) -> In>,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    tx: mpsc::Sender<Out>,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    rx: mpsc::Receiver<In>,
}

/// Held by the running generation.
pub(crate) type SuccessorLink = Link<FromPredecessor, FromSuccessor>;
/// Held by the successor.
pub(crate) type PredecessorLink = Link<FromSuccessor, FromPredecessor>;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl<Out, In> Link<Out, In> {
    pub(crate) fn send(&self, message: Out) -> Result<(), LinkError> {
        self.tx.send(message).map_err(|_| LinkError::Gone)
    }

    /// The next message, waiting until `deadline` or until `abort` returns true.
    pub(crate) fn recv(
        &self,
        deadline: Instant,
        abort: &dyn Fn() -> bool,
    ) -> Result<In, LinkError> {
        loop {
            if abort() {
                return Err(LinkError::Aborted);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(LinkError::TimedOut);
            }
            match self.rx.recv_timeout(left.min(LINK_POLL)) {
                Ok(message) => return Ok(message),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(LinkError::Gone),
            }
        }
    }
}

/// The handoff links of this process, kept across its generations.
#[derive(Default)]
pub(crate) struct Links {
    /// Set when this process starts as a successor; its first generation takes it.
    pub(crate) predecessor: Mutex<Option<PredecessorLink>>,
    successor: Mutex<Option<SuccessorLink>>,
    /// Whether `successor` holds a link; the running generation sleeps on it.
    offered: AtomicBool,
}

impl Links {
    /// For a successor that asks to take over: the running generation wakes and takes it.
    pub(crate) fn offer(&self, link: SuccessorLink) {
        *self.successor.lock_recover() = Some(link);
        crate::threads::raise(&self.offered);
    }

    pub(crate) fn take_successor(&self) -> Option<SuccessorLink> {
        if !self.offered.swap(false, Ordering::AcqRel) {
            return None;
        }
        self.successor.lock_recover().take()
    }

    pub(crate) fn offered(&self) -> &AtomicBool {
        &self.offered
    }
}

type RestartSlot = Arc<Mutex<Option<RestartHook>>>;

/// What only one process may run: edge services, DHCP lease sync, secondary zone refresh, catalog
/// publishing, ZSK rollover, the singleton jobs, the management API and Raft. A generation that
/// starts fresh runs each part as it installs it; a successor installs them all first and runs them
/// once its predecessor has released its own.
pub(crate) struct Exclusive {
    slots: Vec<RestartSlot>,
    deferred: bool,
    jobs: GenerationJobs,
    /// What a take back could not start again, for [`Exclusive::retry`].
    stalled: Mutex<Option<Stalled>>,
}

/// Parts that did not start again, and when to try them next.
struct Stalled {
    parts: Vec<RestartSlot>,
    due: Instant,
    /// How long the try at `due` waits.
    wait: Duration,
}

impl Exclusive {
    pub(crate) fn new(jobs: GenerationJobs, deferred: bool) -> Self {
        Self {
            slots: Vec::new(),
            deferred,
            jobs,
            stalled: Mutex::new(None),
        }
    }

    pub(crate) fn deferred(&self) -> bool {
        self.deferred
    }

    /// `install_restart`, except that a successor only stores the hook.
    pub(crate) fn install(
        &mut self,
        slot: &RestartSlot,
        hook: RestartHook,
        cfg: &Config,
    ) -> Result<(), String> {
        self.slots.push(slot.clone());
        if self.deferred {
            *slot.lock_recover() = Some(hook);
            return Ok(());
        }
        install_restart(slot, hook, cfg)
    }

    /// [`Self::install`] for a restart that hot apply stages: it goes into `slot`, and runs from
    /// there, with the slot locked as [`install_restart`] keeps it.
    pub(crate) fn install_staged(
        &mut self,
        slot: &Arc<Mutex<Option<StagedRestart>>>,
        restart: StagedRestart,
        cfg: &Config,
    ) -> Result<(), String> {
        *slot.lock_recover() = Some(restart);
        let slot = slot.clone();
        let run: RestartHook = Arc::new(move |cfg| {
            if let Some(restart) = slot.lock_recover().as_ref() {
                restart(cfg)?();
            }
            Ok(())
        });
        self.install(&Arc::default(), run, cfg)
    }

    /// For a part whose first start differs from its restart: stores the restart, and returns
    /// whether the caller starts the part now.
    pub(crate) fn install_restart_only(&mut self, slot: &RestartSlot, hook: RestartHook) -> bool {
        self.slots.push(slot.clone());
        *slot.lock_recover() = Some(hook);
        !self.deferred
    }

    /// Runs every hook in the order installed.
    fn start(&self, cfg: &Config) -> Result<(), String> {
        for slot in &self.slots {
            run_restart(slot, cfg)?;
        }
        Ok(())
    }

    /// Starts every part again after a release, each on its own, so one that fails keeps no other
    /// down. [`Exclusive::retry`] tries those that fail again.
    fn restart(&self, cfg: &Config) {
        let parts: Vec<RestartSlot> = self
            .slots
            .iter()
            .filter(|slot| !restarted(slot, cfg))
            .cloned()
            .collect();
        let wait = crate::threads::SHUTDOWN_POLL;
        *self.stalled.lock_recover() = (!parts.is_empty()).then(|| Stalled {
            parts,
            due: Instant::now() + wait,
            wait,
        });
    }

    /// Tries again, once their wait is over, the parts [`Exclusive::restart`] could not start.
    /// Returns when to try next. Each try that leaves one down doubles the wait, so it stays about
    /// as long as they have been down. A config change being applied, which restarts parts itself,
    /// puts the try off by the same wait.
    pub(crate) fn retry(&self, runtime: &SnapshotCell<Config>) -> Option<Instant> {
        let mut stalled = self.stalled.lock_recover();
        let waiting = stalled.as_mut()?;
        if waiting.due > Instant::now() {
            return Some(waiting.due);
        }
        let applying = match crate::config::runtime_config_update_lock().try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        if applying.is_some() {
            let cfg = runtime.load();
            waiting.parts.retain(|slot| !restarted(slot, &cfg));
            waiting.wait = waiting.wait.saturating_mul(2);
        }
        if !waiting.parts.is_empty() {
            waiting.due = Instant::now() + waiting.wait;
            return Some(waiting.due);
        }
        *stalled = None;
        onetdns_core::info!(
            event = "handoff.services_restored",
            "Restarted the services the failed handoff had left stopped"
        );
        None
    }

    /// Stops all of it and waits for its threads, so none still writes a file or holds a port when
    /// the successor starts its own.
    fn release(&self, cfg: &Config) {
        for group in [
            &self.jobs.edge,
            &self.jobs.lease_sync,
            &self.jobs.zone_transfer,
            &self.jobs.zsk_rollover,
            &self.jobs.singletons,
            &self.jobs.control,
        ] {
            group.retire_all();
        }
        // The successor process opens the same Raft address and state file.
        if cfg.cluster_raft {
            crate::cluster::stop_raft();
        }
    }
}

/// Saving statistics and the query log is exclusive too: two processes would overwrite each other's
/// files. A successor starts without it and turns it on once it has added its predecessor's counts.
pub(crate) fn persistence_restart(
    stats: Stats,
    config_path: Option<std::path::PathBuf>,
) -> RestartHook {
    Arc::new(move |cfg: &Config| {
        stats
            .reconfigure_persist(super::hot_apply::persist_opts(cfg, config_path.as_deref()))
            .map_err(|error| format!("Could not save the statistics or the query log: {error}"))
    })
}

/// Runs the hook with its slot locked, as `install_restart` does.
fn run_restart(slot: &RestartSlot, cfg: &Config) -> Result<(), String> {
    let hook = slot.lock_recover();
    hook.as_ref().map_or(Ok(()), |hook| hook(cfg))
}

/// Whether the part in `slot` started again; says why when it did not.
fn restarted(slot: &RestartSlot, cfg: &Config) -> bool {
    let started = run_restart(slot, cfg);
    if let Err(error) = &started {
        onetdns_core::error!(event = "handoff.services_not_restored", %error, "Could not restart a service after the handoff failed; trying it again later");
    }
    started.is_ok()
}

/// What a generation hands to its successor, or takes from its predecessor.
pub(crate) struct Handoff {
    pub(crate) listeners: Arc<ListenerSet>,
    /// Matches the listeners to the config.
    pub(crate) listeners_slot: RestartSlot,
    /// The listeners the dashboard shows.
    pub(crate) registry: Arc<Mutex<Vec<(&'static str, String, String)>>>,
    pub(crate) control_listener: Arc<Mutex<Option<TcpListener>>>,
    pub(crate) control_https_listener: Arc<Mutex<Option<TcpListener>>>,
    pub(crate) exclusive: Exclusive,
    pub(crate) recorder: Recorder,
    pub(crate) stats: Stats,
    pub(crate) auth: Arc<onetdns_control::Auth>,
    pub(crate) audit: onetdns_control::AuditLog,
    pub(crate) jobs: Arc<crate::control_api::JobRegistry>,
    pub(crate) tls_slots: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    pub(crate) forward_stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
    /// What the forwarding resolver was seeded with from the saved upstream statistics.
    pub(crate) upstream_seed: Vec<onetdns_forward::UpstreamStatReport>,
    pub(crate) upstream_stats_path: Option<std::path::PathBuf>,
    pub(crate) config_path: Option<std::path::PathBuf>,
}

impl Handoff {
    /// Serves the predecessor's sockets, then starts the exclusive part once the predecessor has
    /// released its own. If the predecessor ends first, opens the listening addresses itself.
    pub(crate) fn take_over(
        &self,
        link: &PredecessorLink,
        listeners_restart: RestartHook,
        cfg: &Config,
        abort: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        let handed = link
            .send(FromSuccessor::Request)
            .and_then(|()| link.recv(step_deadline(), abort));
        match handed {
            Ok(FromPredecessor::Sockets(mut pool)) => {
                for (addr, slot) in [
                    (cfg.control_listen, &self.control_listener),
                    (cfg.control_listen_https, &self.control_https_listener),
                ] {
                    if let Some(socket) =
                        addr.and_then(|addr| pool.take_tcp(SocketRole::Control, addr).pop())
                    {
                        *slot.lock_recover() = Some(socket);
                    }
                }
                self.listeners.adopt(pool);
            }
            Ok(FromPredecessor::Released(_)) => return Err(OUT_OF_ORDER.to_string()),
            Err(LinkError::Gone) => onetdns_core::info!(
                event = "handoff.predecessor_gone",
                "The previous process ended before handing over its sockets; opening the listening addresses"
            ),
            Err(error) => {
                return Err(format!(
                    "Could not take over from the previous process: {error}"
                ))
            }
        }
        install_restart(&self.listeners_slot, listeners_restart, cfg)?;
        self.listeners.drop_unclaimed();
        let released = link
            .send(FromSuccessor::Reading)
            .and_then(|()| link.recv(step_deadline(), abort));
        match released {
            Ok(FromPredecessor::Released(carried)) => self.carry_in(carried, cfg),
            Err(LinkError::Gone) => self.carry_in(Carried::default(), cfg),
            Ok(FromPredecessor::Sockets(_)) => return Err(OUT_OF_ORDER.to_string()),
            Err(error) => {
                return Err(format!(
                    "The previous process did not release its services: {error}"
                ))
            }
        }
        self.exclusive.start(cfg)
    }

    /// Hands the sockets and the exclusive part to the successor at the other end of `link`. True
    /// when this generation ends: the successor runs everything, or the supervisor says it does.
    /// Otherwise this generation takes back what it handed over and goes on. The exclusive part
    /// comes back only once the supervisor says so, as the successor may run it already.
    pub(crate) fn hand_over(
        &self,
        link: &SuccessorLink,
        cfg: &Config,
        abort: &dyn Fn() -> bool,
    ) -> bool {
        let given = self.give_all(link, cfg, abort);
        let ends = crate::supervisor::settle(matches!(given, Given::All(_)), abort);
        match given {
            Given::All(_) if ends => onetdns_core::info!(
                event = "handoff.completed",
                "Handed the DNS service over to the new process"
            ),
            Given::Failed { .. } if ends => onetdns_core::info!(
                event = "handoff.superseded",
                "The new process took over without this one; this process ends"
            ),
            Given::All(kept) => {
                onetdns_core::warn!(
                    event = "handoff.cancelled",
                    "The new process stopped after taking over and the update was put back; this process serves again"
                );
                self.take_back(kept, cfg);
                self.exclusive.restart(cfg);
            }
            Given::Failed { released } => {
                if released {
                    self.exclusive.restart(cfg);
                }
            }
        }
        ends
    }

    /// What this generation handed over. When the handoff failed, it reads its sockets again.
    fn give_all(&self, link: &SuccessorLink, cfg: &Config, abort: &dyn Fn() -> bool) -> Given {
        let nothing = Given::Failed { released: false };
        if let Err(error) = expect(link, FromSuccessor::Request, abort) {
            onetdns_core::warn!(event = "handoff.not_requested", %error, "The new process did not ask for the listening sockets; this process keeps serving");
            return nothing;
        }
        let (kept, handed) = match self.export() {
            Ok(pools) => pools,
            Err(error) => {
                onetdns_core::warn!(event = "handoff.export_failed", %error, "Could not duplicate the listening sockets for the new process; this process keeps serving");
                return nothing;
            }
        };
        // On Windows a socket read on both sides cannot be stopped reliably, so every listener here
        // stops before the successor reads, and the drain counts from then.
        let mut stopped = None;
        if cfg!(windows) {
            stopped = Some(Instant::now());
            self.listeners.stop_reading();
        } else {
            self.listeners.stop_reading_quic();
        }
        let mut released = false;
        match self.give(link, handed, cfg, abort, stopped, &mut released) {
            Ok(()) => Given::All(kept),
            Err(error) => {
                onetdns_core::warn!(event = "handoff.failed", %error, "Could not hand the DNS service over to the new process; this process serves again");
                self.take_back(kept, cfg);
                Given::Failed { released }
            }
        }
    }

    fn give(
        &self,
        link: &SuccessorLink,
        handed: SocketPool,
        cfg: &Config,
        abort: &dyn Fn() -> bool,
        stopped: Option<Instant>,
        released: &mut bool,
    ) -> Result<(), String> {
        link.send(FromPredecessor::Sockets(handed))
            .map_err(|error| error.to_string())?;
        expect(link, FromSuccessor::Reading, abort)?;
        let stopped = stopped.unwrap_or_else(Instant::now);
        self.listeners.stop_reading();
        self.wait_for_drain(link, stopped + onetdns_core::tcp::DRAIN_LIMIT, abort)?;
        self.listeners.close_all();
        self.exclusive.release(cfg);
        *released = true;
        link.send(FromPredecessor::Released(self.carry_out()))
            .map_err(|error| error.to_string())?;
        expect(link, FromSuccessor::Ready, abort)
    }

    /// Waits, at most until `until`, for the connections this generation accepted to end, so the
    /// statistics it hands over count what they answered. Fails as soon as the successor ends, so
    /// this generation serves again without waiting the drain out.
    fn wait_for_drain(
        &self,
        link: &SuccessorLink,
        until: Instant,
        abort: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        match link.recv(until, &|| abort() || self.listeners.drained()) {
            Err(LinkError::TimedOut) => Ok(()),
            Err(LinkError::Aborted) if !abort() => Ok(()),
            Ok(_) => Err(OUT_OF_ORDER.to_string()),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Exports the statistics, which counts everything still queued and gives the stats file up
    /// with that last state, then closes the query log store and the audit log. Saving resumes
    /// with the exclusive part if the handoff fails.
    fn carry_out(&self) -> Carried {
        let upstreams = self.forward_stats.lock_recover().as_ref().map(|forward| {
            crate::resolver::upstream::stats::upstream_stats_json(&forward.snapshot())
        });
        let mut carried = Carried {
            stats: Some(Vec::new()),
            upstreams,
            sessions: Some(self.auth.export_sessions()),
            jobs: Some(self.jobs.export()),
            guesses: Some(self.auth.export_password_guesses()),
        };
        // The statistics take what the other states leave of the frame.
        carried.stats = self
            .recorder
            .export_state(wire::room(&carried))
            .map_err(|error| {
                onetdns_core::warn!(event = "handoff.stats_not_exported", %error, "Could not hand over the statistics; the new process reads the saved ones");
            })
            .ok();
        if let Err(error) = self.stats.reconfigure_persist(PersistOpts::default()) {
            onetdns_core::warn!(event = "handoff.stats_not_saved", %error, "Could not save the last statistics and query log before handing them over");
        }
        self.audit.stop_saving();
        carried
    }

    /// Adds the predecessor's statistics to what this process counted, or the saved ones when it
    /// handed over none this process can read.
    fn carry_in(&self, carried: Carried, cfg: &Config) {
        self.carry_stats_in(carried.stats, cfg);
        self.carry_upstreams_in(carried.upstreams);
        self.carry_sessions_in(carried.sessions);
        self.carry_jobs_in(carried.jobs);
        self.carry_guesses_in(carried.guesses);
    }

    fn carry_stats_in(&self, state: Option<Vec<u8>>, cfg: &Config) {
        let persist = super::hot_apply::persist_opts(cfg, self.config_path.as_deref());
        let merged = match state {
            Some(state) => self.recorder.merge_state(&state, &persist).or_else(|error| {
                onetdns_core::warn!(event = "handoff.stats_unreadable", %error, "Could not read the statistics the previous process handed over; adding the saved ones instead");
                self.recorder.merge_saved(&persist)
            }),
            None => self.recorder.merge_saved(&persist),
        };
        if let Err(error) = merged {
            onetdns_core::warn!(event = "handoff.stats_not_merged", %error, "Could not add the previous process's statistics; they start over from zero");
        }
    }

    /// This process was seeded from the saved upstream statistics, so it adds only what the
    /// predecessor observed after they were saved. The predecessor saves once more as it releases,
    /// so the file stands in for statistics it could not hand over.
    fn carry_upstreams_in(&self, handed: Option<String>) {
        let Some(forward) = self.forward_stats.lock_recover().clone() else {
            return;
        };
        let saved = || {
            self.upstream_stats_path
                .as_deref()
                .map(crate::resolver::upstream::stats::load_upstream_stats)
                .unwrap_or_default()
        };
        let reports = match handed {
            Some(text) => crate::resolver::upstream::stats::parse_upstream_stats(&text).unwrap_or_else(|error| {
                onetdns_core::warn!(event = "handoff.upstream_stats_unreadable", %error, "Could not read the upstream DNS server statistics the previous process handed over; adding the saved ones instead");
                saved()
            }),
            None => saved(),
        };
        forward.add(&crate::resolver::upstream::stats::observed_since(
            reports,
            &self.upstream_seed,
        ));
    }

    /// Sign-ins live only in memory; without the predecessor's, users sign in again.
    fn carry_sessions_in(&self, handed: Option<Vec<u8>>) {
        let Some(state) = handed else {
            return;
        };
        if let Err(error) = self.auth.adopt_sessions(&state) {
            onetdns_core::warn!(event = "handoff.sessions_unreadable", %error, "Could not read the dashboard sign-ins the previous process handed over; users sign in again");
        }
    }

    /// The dashboard follows a job by its ID, also across the switch.
    fn carry_jobs_in(&self, handed: Option<String>) {
        let Some(state) = handed else {
            return;
        };
        if let Err(error) = self.jobs.adopt(&state) {
            onetdns_core::warn!(event = "handoff.jobs_unreadable", %error, "Could not read the job list the previous process handed over; jobs it started no longer show");
        }
    }

    /// Without the predecessor's tally, a locked password opens and wrong passwords count from
    /// zero. A release that did not hand it over leaves it so.
    fn carry_guesses_in(&self, handed: Option<Vec<u8>>) {
        let Some(state) = handed else {
            return;
        };
        if let Err(error) = self.auth.adopt_password_guesses(&state) {
            onetdns_core::warn!(event = "handoff.password_guesses_unreadable", %error, "Could not read the wrong dashboard passwords the previous process counted; they count from zero");
        }
    }

    /// One pool to hand over and one to keep, so this generation can serve again if the successor
    /// fails. Only the handed one carries the ticket keys: this generation's TLS slots outlive its
    /// listeners.
    fn export(&self) -> std::io::Result<(SocketPool, SocketPool)> {
        let kept = self.listeners.export()?;
        let mut handed = self.listeners.export()?;
        for slot in [&self.control_listener, &self.control_https_listener] {
            if let Some(control) = slot.lock_recover().as_ref() {
                handed.put(
                    SocketRole::Control,
                    control.local_addr()?,
                    ListeningSocket::Tcp(control.try_clone()?),
                );
            }
        }
        if let Some(slots) = self.tls_slots.lock_recover().as_ref() {
            handed.put_ticket_keys(slots.ticket_keys());
        }
        Ok((kept, handed))
    }

    /// Serves again from the sockets kept back.
    fn take_back(&self, kept: SocketPool, cfg: &Config) {
        let closed = self.listeners.take_all();
        self.registry.lock_recover().clear();
        self.listeners.adopt(kept);
        if let Err(error) = run_restart(&self.listeners_slot, cfg) {
            onetdns_core::error!(event = "handoff.listeners_not_restored", %error, "Could not reopen every listening address after the handoff failed");
        }
        self.listeners.drop_unclaimed();
        drop(closed);
    }
}

/// What [`Handoff::give_all`] handed over.
enum Given {
    /// Everything: the successor runs it. The pool is kept back in case it stops.
    All(SocketPool),
    /// The handoff failed; the exclusive part left this process if `released`.
    Failed { released: bool },
}

const OUT_OF_ORDER: &str = "The other process sent its handoff messages out of order";

/// Each step may wait as long as a trial may run.
fn step_deadline() -> Instant {
    Instant::now() + crate::update::trial::TRIAL_DEADLINE
}

fn expect(
    link: &SuccessorLink,
    wanted: FromSuccessor,
    abort: &dyn Fn() -> bool,
) -> Result<(), String> {
    match link.recv(step_deadline(), abort) {
        Ok(got) if got == wanted => Ok(()),
        Ok(_) => Err(OUT_OF_ORDER.to_string()),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/generation/handoff/testing.rs"]
pub(super) mod testing;

#[cfg(test)]
#[path = "../../tests/unit/generation/handoff.rs"]
mod tests;
