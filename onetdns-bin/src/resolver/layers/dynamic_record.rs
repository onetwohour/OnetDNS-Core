//! Records that choose their answer by mode and health, and the executor for their health probes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;

use onetdns_config::{WhenDown, MAX_DYNAMIC_RECORD_VALUES};
use onetdns_core::MutexExt;
use onetdns_proto::{Message, Name, RData, Record, RecordType};

use super::{answer_message, configured_name_key, outcome_to_option};
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

// A set of a record's values is a bit set in a `u64`.
const _: () = assert!(MAX_DYNAMIC_RECORD_VALUES <= u64::BITS as usize);

/// How old the last round of probes may get before the next query starts another.
const PROBE_AFTER: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_millis(400);
/// Set in a probe result when the address was up.
const UP: u64 = 1 << 63;

struct DynRec {
    qtype: RecordType,
    ttl: u32,
    values: Box<[(IpAddr, u32)]>,
    pick: Pick,
}

enum Pick {
    Random,
    /// The sum of the weights.
    Weighted(u64),
    RoundRobin(AtomicUsize),
    /// Failover without probing.
    Every,
    Failover(Arc<Probes>),
}

enum Selection {
    /// Positions in the record's values.
    Values(u64),
    ServFail,
}

impl DynRec {
    fn select(&self) -> Selection {
        let count = self.values.len();
        let one = |index: usize| Selection::Values(bit(index));
        match &self.pick {
            Pick::Random => one((random_u64() % count as u64) as usize),
            Pick::Weighted(total) => one(self.weighted(*total)),
            Pick::RoundRobin(next) => one(next.fetch_add(1, Ordering::Relaxed) % count),
            Pick::Every => Selection::Values(u64::MAX >> (u64::BITS as usize - count)),
            Pick::Failover(probes) => probes.select(&self.values),
        }
    }

    fn weighted(&self, total: u64) -> usize {
        if total == 0 {
            return 0;
        }
        let mut r = random_u64() % total;
        for (index, (_, weight)) in self.values.iter().enumerate() {
            let weight = u64::from(*weight);
            if r < weight {
                return index;
            }
            r -= weight;
        }
        0
    }

    fn records(&self, name: &Name, chosen: u64) -> Vec<Record> {
        positions(chosen)
            .map(|index| {
                let data = match self.values[index].0 {
                    IpAddr::V4(address) => RData::A(address),
                    IpAddr::V6(address) => RData::Aaaa(address),
                };
                Record::new(name.clone(), self.ttl, data)
            })
            .collect()
    }
}

/// What failover knows about its addresses, in atomics so that queries never wait on each other or
/// on the probe workers.
struct Probes {
    name: String,
    port: u16,
    when_down: WhenDown,
    /// When the last round of probes started; 0 before the first.
    round: AtomicU64,
    addresses: Box<[Probe]>,
}

/// Times are when the round started, in nanoseconds of uptime, so the addresses one round found up
/// share one `up_at`.
#[derive(Default)]
struct Probe {
    /// The last round's result, with `UP` set if the address was up; 0 before the first.
    last: AtomicU64,
    /// The last round that found the address up; 0 before one has.
    up_at: AtomicU64,
}

impl Probes {
    /// Answers from what the last rounds found, counting an address not probed yet as up, and
    /// starts the next round once the last is old enough; queries never wait for a probe.
    fn select(self: &Arc<Self>, values: &[(IpAddr, u32)]) -> Selection {
        let up = self.up();
        self.probe_if_due(values, uptime_ns());
        if up != 0 {
            return Selection::Values(up);
        }
        match self.when_down {
            WhenDown::First => Selection::Values(bit(0)),
            WhenDown::LastKnownHealthy => Selection::Values(match self.up_last() {
                0 => bit(0),
                last => last,
            }),
            WhenDown::NoData => Selection::Values(0),
            WhenDown::ServFail => Selection::ServFail,
        }
    }

    fn up(&self) -> u64 {
        let mut up = 0;
        for (index, probe) in self.addresses.iter().enumerate() {
            let last = probe.last.load(Ordering::Relaxed);
            if last == 0 || last & UP != 0 {
                up |= bit(index);
            }
        }
        up
    }

    /// The addresses found up by the latest round that found any up.
    fn up_last(&self) -> u64 {
        let (mut latest, mut set) = (0, 0);
        for (index, probe) in self.addresses.iter().enumerate() {
            let at = probe.up_at.load(Ordering::Relaxed);
            if at > latest {
                (latest, set) = (at, 0);
            }
            if at != 0 && at == latest {
                set |= bit(index);
            }
        }
        set
    }

    fn probe_if_due(self: &Arc<Self>, values: &[(IpAddr, u32)], now: u64) {
        let last = self.round.load(Ordering::Relaxed);
        let due = last == 0 || Duration::from_nanos(now.saturating_sub(last)) > PROBE_AFTER;
        if !due
            || self
                .round
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let mut skipped = 0usize;
        for (index, &(address, _)) in values.iter().enumerate() {
            let probes = self.clone();
            let queued = submit_health_probe(move || {
                let up = tcp_reachable(address, probes.port);
                if let Some(previous) = probes.record(index, up, now) {
                    probes.report(address, previous, up);
                }
            });
            skipped += usize::from(!queued);
        }
        if skipped > 0 {
            onetdns_core::debug!(
                event = "dynamic_records.probe_queue_full",
                name = %self.name,
                skipped,
                "The health check queue is full; skipping some checks"
            );
        }
    }

    /// Stores what the round started at `round` found, unless a later round's result is in, and
    /// returns the result it replaced.
    fn record(&self, index: usize, up: bool, round: u64) -> Option<u64> {
        let probe = &self.addresses[index];
        if up {
            probe.up_at.fetch_max(round, Ordering::Relaxed);
        }
        let result = if up { round | UP } else { round };
        probe
            .last
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                (last & !UP < round).then_some(result)
            })
            .ok()
    }

    fn report(&self, address: IpAddr, previous: u64, up: bool) {
        let was_up = previous & UP != 0;
        if up && previous != 0 && !was_up {
            onetdns_core::info!(
                event = "dynamic_records.address_up",
                name = %self.name,
                address = %address,
                port = self.port,
                "A dynamic record address accepts health check connections again"
            );
        } else if !up && (previous == 0 || was_up) {
            onetdns_core::warn!(
                event = "dynamic_records.address_down",
                name = %self.name,
                address = %address,
                port = self.port,
                "A dynamic record address did not accept the health check connection"
            );
        }
    }
}

fn bit(index: usize) -> u64 {
    1 << index
}

fn positions(mut set: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        (set != 0).then(|| {
            let index = set.trailing_zeros() as usize;
            set &= set - 1;
            index
        })
    })
}

fn random_u64() -> u64 {
    u64::from_le_bytes(onetdns_core::ephemeral_random_array())
}

fn uptime_ns() -> u64 {
    u64::try_from(onetdns_core::uptime().as_nanos()).unwrap_or(u64::MAX) & !UP
}

fn tcp_reachable(ip: IpAddr, port: u16) -> bool {
    std::net::TcpStream::connect_timeout(&std::net::SocketAddr::new(ip, port), PROBE_TIMEOUT)
        .is_ok()
}

type HealthProbeJob = Box<dyn FnOnce() + Send + 'static>;

const HEALTH_PROBE_WORKERS: usize = 8;
/// Without a cap, backed-up probes would pile up without bound.
const HEALTH_PROBE_QUEUE: usize = 256;
static HEALTH_PROBE_EXECUTOR: OnceLock<mpsc::SyncSender<HealthProbeJob>> = OnceLock::new();
#[cfg(test)]
static HEALTH_PROBE_ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static HEALTH_PROBE_PEAK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
struct HealthProbeActivity;

#[cfg(test)]
impl HealthProbeActivity {
    fn enter() -> Self {
        use std::sync::atomic::Ordering;
        let active = HEALTH_PROBE_ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
        HEALTH_PROBE_PEAK.fetch_max(active, Ordering::SeqCst);
        Self
    }
}

#[cfg(test)]
impl Drop for HealthProbeActivity {
    fn drop(&mut self) {
        HEALTH_PROBE_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Started on first use.
fn health_probe_executor() -> &'static mpsc::SyncSender<HealthProbeJob> {
    HEALTH_PROBE_EXECUTOR.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<HealthProbeJob>(HEALTH_PROBE_QUEUE);
        let rx = Arc::new(Mutex::new(rx));
        for index in 0..HEALTH_PROBE_WORKERS {
            let rx = rx.clone();
            if let Err(error) = std::thread::Builder::new()
                .name(format!("onetdns-health-probe-{index}"))
                .spawn(move || loop {
                    let job = rx.lock_recover().recv();
                    match job {
                        Ok(job) => {
                            #[cfg(test)]
                            let _activity = HealthProbeActivity::enter();
                            job();
                        }
                        Err(_) => break,
                    }
                })
            {
                onetdns_core::warn!(event = "dynamic_records.probe_worker_start_failed", %error, index, "Could not start a health check thread for dynamic records; fewer checks run at once");
                break;
            }
        }
        tx
    })
}

/// A full queue skips this probe.
fn submit_health_probe(job: impl FnOnce() + Send + 'static) -> bool {
    health_probe_executor().try_send(Box::new(job)).is_ok()
}

pub struct DynamicRecordLayer {
    inner: Arc<dyn Resolver>,
    records: HashMap<Vec<u8>, Vec<DynRec>>,
}

impl DynamicRecordLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        cfg: &[onetdns_config::DynamicRecord],
    ) -> Result<Self, String> {
        let mut records: HashMap<Vec<u8>, Vec<DynRec>> = HashMap::new();
        for (index, r) in cfg.iter().enumerate() {
            let record = dyn_rec(index, r)?;
            let name_key = configured_name_key(&r.name)
                .ok_or_else(|| format!("dynamic_records[{index}].name is not a valid DNS name"))?;
            let records_for_name = records.entry(name_key).or_default();
            if records_for_name
                .iter()
                .any(|existing| existing.qtype == record.qtype)
            {
                return Err(format!(
                    "dynamic_records[{index}] defines the same name and qtype twice"
                ));
            }
            records_for_name.push(record);
        }
        Ok(DynamicRecordLayer { inner, records })
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

fn dyn_rec(index: usize, r: &onetdns_config::DynamicRecord) -> Result<DynRec, String> {
    let qtype = match r.qtype.as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        other => {
            return Err(format!(
                "dynamic_records[{index}].qtype has a value that is not allowed: '{other}'"
            ));
        }
    };
    let values = r
        .values
        .iter()
        .enumerate()
        .map(|(item, value)| dyn_value(index, item, value, qtype))
        .collect::<Result<Box<[_]>, String>>()?;
    if values.is_empty() {
        return Err(format!(
            "dynamic_records[{index}].values needs at least one IP address"
        ));
    }
    if values.len() > MAX_DYNAMIC_RECORD_VALUES {
        return Err(format!(
            "dynamic_records[{index}].values has more than {MAX_DYNAMIC_RECORD_VALUES} addresses"
        ));
    }
    let pick = match r.mode.as_str() {
        "random" => Pick::Random,
        "weighted" => Pick::Weighted(values.iter().map(|(_, w)| u64::from(*w)).sum()),
        "round_robin" => Pick::RoundRobin(AtomicUsize::new(0)),
        "failover" if r.probe_port == 0 => Pick::Every,
        "failover" => Pick::Failover(Arc::new(Probes {
            name: r.name.clone(),
            port: r.probe_port,
            when_down: r.when_down,
            round: AtomicU64::new(0),
            addresses: values.iter().map(|_| Probe::default()).collect(),
        })),
        other => {
            return Err(format!(
                "dynamic_records[{index}].mode has a value that is not allowed: '{other}'"
            ));
        }
    };
    Ok(DynRec {
        qtype,
        ttl: r.ttl,
        values,
        pick,
    })
}

/// `address` or `address|weight`.
fn dyn_value(
    index: usize,
    item: usize,
    value: &str,
    qtype: RecordType,
) -> Result<(IpAddr, u32), String> {
    let (address, weight) = match value.split_once('|') {
        Some((address, weight)) => (
            address.trim(),
            weight.trim().parse::<u32>().map_err(|_| {
                format!("dynamic_records[{index}].values[{item}] has an invalid weight")
            })?,
        ),
        None => (value.trim(), 1),
    };
    let ip = address.parse::<IpAddr>().map_err(|_| {
        format!("dynamic_records[{index}].values[{item}] has an invalid IP address")
    })?;
    if (qtype == RecordType::A) != ip.is_ipv4() {
        return Err(format!(
            "dynamic_records[{index}].values[{item}] has an IP address family that does not match qtype"
        ));
    }
    Ok((ip, weight))
}

impl Resolver for DynamicRecordLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let Some(q) = req.questions.first() else {
            return self.inner.resolve_outcome(req);
        };
        let mut key = [0u8; 255];
        let rec = q
            .name
            .canonical_key_into(&mut key)
            .and_then(|key| self.records.get(key))
            .and_then(|records| records.iter().find(|record| record.qtype == q.qtype));
        let Some(rec) = rec else {
            return self.inner.resolve_outcome(req);
        };
        match rec.select() {
            Selection::Values(chosen) => ResolveOutcome::Response(answer_message(
                req.header.id,
                q.name.clone(),
                rec.qtype,
                rec.records(&q.name, chosen),
            )),
            Selection::ServFail => ResolveOutcome::Failure(ResolveFailure::Permanent(None)),
        }
    }
}

#[cfg(test)]
mod tests;
