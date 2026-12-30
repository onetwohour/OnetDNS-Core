//! Background jobs a generation owns, and stopping them before the next generation starts its
//! own.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::signal::Signal;

use super::ControlListeners;
use crate::config::RestartHook;
use crate::threads::JobGroup;
use crate::zones::signing::spawn_resign_timer;
use crate::zones::ZoneState;
use crate::{filters, resolver::upstream, tls_material};

/// Starts the list refresh, DNSSEC re-signing, ACME renewal and upstream statistics writer after
/// stopping and joining the ones started before. `jobs` joins them when it retires, so once that
/// returns no download, signature, certificate order or statistics write of theirs is still running.
/// A hot apply does not restart them, so each reads `runtime_cfg` as it runs.
pub(super) fn singletons_restart(
    jobs: Arc<JobGroup>,
    runtime_cfg: Arc<onetdns_core::SnapshotCell<Config>>,
    filters: filters::runtime::FilterState,
    zones: ZoneState,
    forward_stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
    stats_path: Option<PathBuf>,
    acme_renewal: tls_material::AcmeRenewal,
) -> RestartHook {
    Arc::new(move |_: &Config| -> Result<(), String> {
        let stop = jobs.restart();
        let thread = filters
            .spawn_refresh(&stop)
            .map_err(|error| error.to_string())?;
        jobs.keep("filter-refresh", thread);
        let thread = spawn_resign_timer(zones.clone(), stop.clone())
            .map_err(|error| format!("Could not start the DNSSEC re-signing thread: {error}"))?;
        jobs.keep("dnssec-resign", thread);
        let thread = acme_renewal
            .clone()
            .spawn(stop.clone())
            .map_err(|error| format!("Could not start the ACME renewal thread: {error}"))?;
        jobs.keep("acme-renew", thread);
        if let Some(path) = &stats_path {
            let thread = upstream::stats::spawn_flush(
                path.clone(),
                forward_stats.clone(),
                runtime_cfg.clone(),
                stop,
            )
            .map_err(|error| {
                format!("Could not start the upstream DNS server statistics writer thread: {error}")
            })?;
            jobs.keep("upstream-stats-flush", thread);
        }
        Ok(())
    })
}

/// Jobs stopped and restarted on config changes, each group with its own stop signal. When a
/// generation ends, `spawn_retire` signals every group; a group added without it outlives its
/// generation.
#[derive(Clone)]
pub(crate) struct GenerationJobs {
    /// DHCP, DHCPv6, router advertisements and TFTP.
    pub(crate) edge: Arc<JobGroup>,
    /// Jobs attached to the recursive resolver; rebuilding it stops the old ones.
    pub(super) recursor: Arc<JobGroup>,
    pub(super) control: ControlListeners,
    /// Secondary zone refresh and upkeep of the published catalog.
    pub(crate) zone_transfer: Arc<JobGroup>,
    pub(crate) lease_sync: Arc<JobGroup>,
    /// Restarted when the zone list or interval changes.
    pub(crate) zsk_rollover: Arc<JobGroup>,
    /// Jobs only one process may run, so a handoff stops them before the next process starts its
    /// own.
    pub(crate) singletons: Arc<JobGroup>,
}

impl GenerationJobs {
    /// Only the management listeners carry over from the previous generation.
    pub(super) fn new(control: ControlListeners) -> Self {
        Self {
            edge: Arc::default(),
            recursor: Arc::default(),
            control,
            zone_transfer: Arc::default(),
            lease_sync: Arc::default(),
            zsk_rollover: Arc::default(),
            singletons: Arc::default(),
        }
    }

    /// Starts the thread that signals every registered group when the generation ends; without it
    /// those threads hold their ports into the next generation.
    pub(super) fn spawn_retire(
        &self,
        shutdown: Arc<Signal>,
        reload: Arc<Signal>,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        let jobs = self.clone();
        std::thread::Builder::new()
            .name("generation-retire".into())
            .spawn(move || {
                onetdns_core::signal::wait_any(&[&shutdown]);
                jobs.edge.retire_all();
                jobs.recursor.retire_all();
                // The next generation closes them once it has opened its own.
                if !reload.is_raised() {
                    jobs.control.close();
                }
                jobs.zone_transfer.retire_all();
                jobs.lease_sync.retire_all();
                jobs.zsk_rollover.retire_all();
                jobs.singletons.retire_all();
            })
    }
}
