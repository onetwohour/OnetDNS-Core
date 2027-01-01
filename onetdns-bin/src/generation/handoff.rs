use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_config::restart::RestartHook;
use onetdns_config::Config;
use onetdns_control::{PersistOpts, Recorder, Stats};
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_resolver::upstream::stats::{
    load_upstream_stats, observed_since, parse_upstream_stats, upstream_stats_json,
};

use super::restart::{install_restart, run_restart, Exclusive, RestartSlot};
use crate::link::{
    wire, Carried, FromPredecessor, FromSuccessor, LinkError, PredecessorLink, SocketPool,
    SuccessorLink,
};
use crate::tls_material::slots::TlsSlots;
use crate::transport::listeners::ListenerSet;

const DRAIN_POLL: Duration = Duration::from_millis(20);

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

pub(crate) struct Handoff {
    pub(crate) listeners: Arc<ListenerSet>,
    pub(crate) listeners_slot: RestartSlot,
    pub(crate) exclusive: Exclusive,
    pub(crate) recorder: Recorder,
    pub(crate) stats: Stats,
    pub(crate) auth: Arc<onetdns_control::Auth>,
    pub(crate) audit: onetdns_control::AuditLog,
    pub(crate) jobs: Arc<crate::control_api::JobRegistry>,
    pub(crate) tls_slots: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    pub(crate) forward_slot: onetdns_resolver::backend::ForwardSlot,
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
                self.listeners.sockets.adopt(pool);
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
        self.listeners.sockets.drop_unclaimed();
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
        let forwarder = self.forward_slot.forwarder();
        let upstreams = forwarder.map(|forwarder| upstream_stats_json(&forwarder.stats()));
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
        let Some(forwarder) = self.forward_slot.forwarder() else {
            return;
        };
        let saved = || {
            let path = self.upstream_stats_path.as_deref();
            path.map(load_upstream_stats).unwrap_or_default()
        };
        let reports = match handed {
            Some(text) => parse_upstream_stats(&text).unwrap_or_else(|error| {
                onetdns_core::warn!(event = "handoff.upstream_stats_unreadable", %error, "Could not read the upstream DNS server statistics the previous process handed over; adding the saved ones instead");
                saved()
            }),
            None => saved(),
        };
        forwarder.add_stats(&observed_since(reports, &self.upstream_seed));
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
        self.listeners.sockets.adopt(kept);
        if let Err(error) = run_restart(&self.listeners_slot, cfg) {
            onetdns_core::error!(event = "handoff.listeners_not_restored", %error, "Could not reopen every listening address after the handoff failed");
        }
        self.listeners.sockets.drop_unclaimed();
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
#[path = "../../tests/unit/generation/handoff.rs"]
mod tests;
