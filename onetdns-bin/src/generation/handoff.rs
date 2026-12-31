use std::net::{SocketAddr, TcpListener, UdpSocket};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use onetdns_config::Config;
use onetdns_control::{PersistOpts, Recorder, Stats};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use onetdns_core::signal;
use onetdns_core::signal::Signal;
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_runtime::stream::StreamListener;
use zeroize::Zeroizing;

use super::GenerationJobs;
use crate::config::{install_restart, RestartHook, StagedRestart};
use crate::transport::{ListenerSet, TicketKeys, TlsSlots};

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod wire;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketRole {
    Do53,
    Dot,
    Doh,
    Doq,
    Doh3,
    Dnscrypt,
    Control,
}

#[derive(Debug)]
pub(crate) enum ListeningSocket {
    Udp(UdpSocket),
    Tcp(TcpListener),
}

/// Port 0 never matches: the configured address differs from the bound one.
#[derive(Default)]
pub(crate) struct SocketPool {
    entries: Vec<(SocketRole, SocketAddr, ListeningSocket)>,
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

    pub(crate) fn take_udp(&mut self, role: SocketRole, addr: SocketAddr) -> Vec<UdpSocket> {
        self.take(role, addr, |socket| match socket {
            ListeningSocket::Udp(socket) => Ok(socket),
            other => Err(other),
        })
    }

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

#[derive(Debug)]
pub(crate) enum FromPredecessor {
    /// The QUIC sockets are no longer read on this side.
    Sockets(SocketPool),
    Released(Carried),
}

#[derive(Debug, Default)]
pub(crate) struct Carried {
    pub(crate) stats: Option<Vec<u8>>,
    pub(crate) upstreams: Option<String>,
    pub(crate) sessions: Option<Vec<u8>>,
    pub(crate) jobs: Option<String>,
    pub(crate) guesses: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FromSuccessor {
    Request,
    Reading,
    Ready,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkError {
    Gone,
    TimedOut,
    Aborted,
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

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const LINK_POLL: Duration = Duration::from_millis(200);
const DRAIN_POLL: Duration = Duration::from_millis(20);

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

pub(crate) type SuccessorLink = Link<FromPredecessor, FromSuccessor>;
pub(crate) type PredecessorLink = Link<FromSuccessor, FromPredecessor>;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl<Out, In> Link<Out, In> {
    pub(crate) fn send(&self, message: Out) -> Result<(), LinkError> {
        self.tx.send(message).map_err(|_| LinkError::Gone)
    }

    pub(crate) fn recv(&self, deadline: Instant, stop: &[&Signal]) -> Result<In, LinkError> {
        loop {
            if signal::any_raised(stop) {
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

#[derive(Default)]
pub(crate) struct Links {
    pub(crate) predecessor: Mutex<Option<PredecessorLink>>,
    successor: Mutex<Offer>,
}

#[derive(Default)]
struct Offer {
    link: Option<SuccessorLink>,
    made: Arc<Signal>,
}

impl Links {
    pub(crate) fn offer(&self, link: SuccessorLink) {
        let mut offer = self.successor.lock_recover();
        offer.link = Some(link);
        offer.made.raise();
    }

    pub(crate) fn take_successor(&self) -> Option<SuccessorLink> {
        let mut offer = self.successor.lock_recover();
        let link = offer.link.take()?;
        offer.made = Arc::default();
        Some(link)
    }

    pub(crate) fn offered(&self) -> Arc<Signal> {
        self.successor.lock_recover().made.clone()
    }
}

type RestartSlot = Arc<Mutex<Option<RestartHook>>>;

/// A successor installs all of these first and runs them once released.
pub(crate) struct Exclusive {
    slots: Vec<RestartSlot>,
    deferred: bool,
    jobs: GenerationJobs,
    stalled: Mutex<Option<Stalled>>,
}

const FIRST_RETRY: Duration = Duration::from_millis(500);

struct Stalled {
    parts: Vec<RestartSlot>,
    due: Instant,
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

    /// Returns whether the caller starts the part now.
    pub(crate) fn install_restart_only(&mut self, slot: &RestartSlot, hook: RestartHook) -> bool {
        self.slots.push(slot.clone());
        *slot.lock_recover() = Some(hook);
        !self.deferred
    }

    fn start(&self, cfg: &Config) -> Result<(), String> {
        for slot in &self.slots {
            run_restart(slot, cfg)?;
        }
        Ok(())
    }

    /// Each on its own, so one that fails keeps no other down.
    fn restart(&self, cfg: &Config) {
        let parts: Vec<RestartSlot> = self
            .slots
            .iter()
            .filter(|slot| !restarted(slot, cfg))
            .cloned()
            .collect();
        let wait = FIRST_RETRY;
        *self.stalled.lock_recover() = (!parts.is_empty()).then(|| Stalled {
            parts,
            due: Instant::now() + wait,
            wait,
        });
    }

    /// The wait doubles, so it stays about as long as they have been down.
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

    fn release(&self, cfg: &Config) {
        for group in [
            &self.jobs.edge,
            &self.jobs.lease_sync,
            &self.jobs.zone_transfer,
            &self.jobs.zsk_rollover,
            &self.jobs.singletons,
        ] {
            group.retire_all();
        }
        self.jobs.control.release();
        // The successor process opens the same Raft address and state file.
        if cfg.cluster_raft {
            crate::cluster::stop_raft();
        }
    }
}

/// Two processes would overwrite each other's files.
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

fn run_restart(slot: &RestartSlot, cfg: &Config) -> Result<(), String> {
    let hook = slot.lock_recover();
    hook.as_ref().map_or(Ok(()), |hook| hook(cfg))
}

fn restarted(slot: &RestartSlot, cfg: &Config) -> bool {
    let started = run_restart(slot, cfg);
    if let Err(error) = &started {
        onetdns_core::error!(event = "handoff.services_not_restored", %error, "Could not restart a service after the handoff failed; trying it again later");
    }
    started.is_ok()
}

pub(crate) struct Handoff {
    pub(crate) listeners: Arc<ListenerSet>,
    pub(crate) listeners_slot: RestartSlot,
    pub(crate) registry: Arc<Mutex<Vec<(&'static str, String, String)>>>,
    pub(crate) exclusive: Exclusive,
    pub(crate) recorder: Recorder,
    pub(crate) stats: Stats,
    pub(crate) auth: Arc<onetdns_control::Auth>,
    pub(crate) audit: onetdns_control::AuditLog,
    pub(crate) jobs: Arc<crate::control_api::JobRegistry>,
    pub(crate) tls_slots: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    pub(crate) forward_stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
    pub(crate) upstream_seed: Vec<onetdns_forward::UpstreamStatReport>,
    pub(crate) upstream_stats_path: Option<std::path::PathBuf>,
    pub(crate) config_path: Option<std::path::PathBuf>,
}

impl Handoff {
    pub(crate) fn take_over(
        &self,
        link: &PredecessorLink,
        listeners_restart: RestartHook,
        cfg: &Config,
        stop: &[&Signal],
    ) -> Result<(), String> {
        let handed = link
            .send(FromSuccessor::Request)
            .and_then(|()| link.recv(step_deadline(), stop));
        match handed {
            Ok(FromPredecessor::Sockets(mut pool)) => {
                self.exclusive.jobs.control.adopt(&mut pool, cfg);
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
            .and_then(|()| link.recv(step_deadline(), stop));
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

    /// After a failure the exclusive part returns only once the supervisor says so.
    pub(crate) fn hand_over(&self, link: &SuccessorLink, cfg: &Config, stop: &[&Signal]) -> bool {
        let given = self.give_all(link, cfg, stop);
        let ends = crate::supervisor::settle(matches!(given, Given::All(_)), stop);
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

    fn give_all(&self, link: &SuccessorLink, cfg: &Config, stop: &[&Signal]) -> Given {
        let nothing = Given::Failed { released: false };
        if let Err(error) = expect(link, FromSuccessor::Request, stop) {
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
        // On Windows a socket read on both sides cannot be stopped reliably.
        let mut stopped = None;
        if cfg!(windows) {
            stopped = Some(Instant::now());
            self.listeners.stop_reading();
        } else {
            self.listeners.stop_reading_quic();
        }
        let mut released = false;
        match self.give(link, handed, cfg, stop, stopped, &mut released) {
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
        stop: &[&Signal],
        stopped: Option<Instant>,
        released: &mut bool,
    ) -> Result<(), String> {
        link.send(FromPredecessor::Sockets(handed))
            .map_err(|error| error.to_string())?;
        expect(link, FromSuccessor::Reading, stop)?;
        let stopped = stopped.unwrap_or_else(Instant::now);
        self.listeners.stop_reading();
        let until = stopped + onetdns_core::tcp::DRAIN_LIMIT;
        wait_for_drain(link, until, stop, || self.listeners.drained())?;
        self.listeners.close_all();
        self.exclusive.release(cfg);
        *released = true;
        link.send(FromPredecessor::Released(self.carry_out()))
            .map_err(|error| error.to_string())?;
        expect(link, FromSuccessor::Ready, stop)
    }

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

    /// Seeded from the saved statistics, so only what came after them is added.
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

    fn carry_sessions_in(&self, handed: Option<Vec<u8>>) {
        let Some(state) = handed else {
            return;
        };
        if let Err(error) = self.auth.adopt_sessions(&state) {
            onetdns_core::warn!(event = "handoff.sessions_unreadable", %error, "Could not read the dashboard sign-ins the previous process handed over; users sign in again");
        }
    }

    fn carry_jobs_in(&self, handed: Option<String>) {
        let Some(state) = handed else {
            return;
        };
        if let Err(error) = self.jobs.adopt(&state) {
            onetdns_core::warn!(event = "handoff.jobs_unreadable", %error, "Could not read the job list the previous process handed over; jobs it started no longer show");
        }
    }

    /// Without the tally a locked password would open again.
    fn carry_guesses_in(&self, handed: Option<Vec<u8>>) {
        let Some(state) = handed else {
            return;
        };
        if let Err(error) = self.auth.adopt_password_guesses(&state) {
            onetdns_core::warn!(event = "handoff.password_guesses_unreadable", %error, "Could not read the wrong dashboard passwords the previous process counted; they count from zero");
        }
    }

    /// Only the handed pool carries the ticket keys; the TLS slots here keep theirs.
    fn export(&self) -> std::io::Result<(SocketPool, SocketPool)> {
        let kept = self.listeners.export()?;
        let mut handed = self.listeners.export()?;
        self.exclusive.jobs.control.export(&mut handed)?;
        if let Some(slots) = self.tls_slots.lock_recover().as_ref() {
            handed.put_ticket_keys(slots.ticket_keys());
        }
        Ok((kept, handed))
    }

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

enum Given {
    All(SocketPool),
    /// The exclusive part left this process if `released`.
    Failed {
        released: bool,
    },
}

const OUT_OF_ORDER: &str = "The other process sent its handoff messages out of order";

/// Each step may wait as long as a trial may run.
fn step_deadline() -> Instant {
    Instant::now() + crate::update::trial::TRIAL_DEADLINE
}

/// Fails as soon as the successor ends, so this generation serves again at once.
fn wait_for_drain(
    link: &SuccessorLink,
    until: Instant,
    stop: &[&Signal],
    mut drained: impl FnMut() -> bool,
) -> Result<(), String> {
    while Instant::now() < until && !drained() {
        match link.recv(until.min(Instant::now() + DRAIN_POLL), stop) {
            Err(LinkError::TimedOut) => {}
            Ok(_) => return Err(OUT_OF_ORDER.to_string()),
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

fn expect(link: &SuccessorLink, wanted: FromSuccessor, stop: &[&Signal]) -> Result<(), String> {
    match link.recv(step_deadline(), stop) {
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
