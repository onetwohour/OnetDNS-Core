//! Records that choose their answer by mode and health, and the thread that probes their health.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use onetdns_config::WhenDown;
use onetdns_core::poll::{AsSocket, Interest, PacedPoll};
use onetdns_core::{upstream, MutexExt};
use onetdns_proto::{Message, Name, RData, Record, RecordType};

use super::{answer_message, configured_name_key, outcome_to_option};
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// How old the last round of probes may get before the next query starts another.
const PROBE_AFTER: Duration = Duration::from_secs(5);
/// RFC 6298 resends a lost SYN after 1 s and again 2 s later; waiting 3 s survives one loss.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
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

impl DynRec {
    /// None fails the query.
    fn answer(&self, name: &Name) -> Option<Vec<Record>> {
        let count = self.values.len();
        let index = match &self.pick {
            Pick::Random => (random_u64() % count as u64) as usize,
            Pick::Weighted(total) => self.weighted(*total),
            Pick::RoundRobin(next) => next.fetch_add(1, Ordering::Relaxed) % count,
            Pick::Every => return Some(self.records(name, |_| true)),
            Pick::Failover(probes) => return probes.answer(self, name),
        };
        Some(vec![self.record(name, index)])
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

    fn record(&self, name: &Name, index: usize) -> Record {
        let data = match self.values[index].0 {
            IpAddr::V4(address) => RData::A(address),
            IpAddr::V6(address) => RData::Aaaa(address),
        };
        Record::new(name.clone(), self.ttl, data)
    }

    fn records(&self, name: &Name, chosen: impl Fn(usize) -> bool) -> Vec<Record> {
        (0..self.values.len())
            .filter(|&index| chosen(index))
            .map(|index| self.record(name, index))
            .collect()
    }
}

/// What failover knows about its addresses, in atomics so that queries never wait on each other or
/// on the probe thread.
struct Probes {
    name: String,
    when_down: WhenDown,
    /// When the last round of probes started; 0 before the first.
    round: AtomicU64,
    addresses: Box<[Arc<Probe>]>,
}

/// What the probes found at each target, for every chain of the generation: a chain built again
/// for an unrelated change does not count an address found down as up.
#[derive(Default)]
pub struct HealthChecks {
    targets: Mutex<HashMap<SocketAddr, Weak<Probe>>>,
}

impl HealthChecks {
    /// Only chain builds take the lock.
    fn probes(&self, targets: impl Iterator<Item = SocketAddr>) -> Box<[Arc<Probe>]> {
        let mut known = self.targets.lock_recover();
        known.retain(|_, probe| probe.strong_count() > 0);
        targets
            .map(|target| {
                known
                    .get(&target)
                    .and_then(Weak::upgrade)
                    .unwrap_or_else(|| {
                        let probe = Arc::new(Probe::new(target));
                        known.insert(target, Arc::downgrade(&probe));
                        probe
                    })
            })
            .collect()
    }
}

/// Times are when the round started, in nanoseconds of uptime, so the addresses one round found up
/// share one `up_at`.
struct Probe {
    target: SocketAddr,
    /// The last round's result, with `UP` set if the address was up; 0 before the first.
    last: AtomicU64,
    /// The last round that found the address up; 0 before one has.
    up_at: AtomicU64,
}

impl Probe {
    fn new(target: SocketAddr) -> Self {
        Probe {
            target,
            last: AtomicU64::new(0),
            up_at: AtomicU64::new(0),
        }
    }
}

impl Probes {
    /// Answers from what the last rounds found, counting an address not probed yet as up, and
    /// starts the next round once the last is old enough; queries never wait for a probe.
    fn answer(self: &Arc<Self>, rec: &DynRec, name: &Name) -> Option<Vec<Record>> {
        let up = rec.records(name, |index| {
            let last = self.addresses[index].last.load(Ordering::Relaxed);
            last == 0 || last & UP != 0
        });
        self.probe_if_due(uptime_ns());
        if !up.is_empty() {
            return Some(up);
        }
        let first = || vec![rec.record(name, 0)];
        match self.when_down {
            WhenDown::First => Some(first()),
            WhenDown::LastKnownHealthy => {
                let last = self.up_last(rec, name);
                Some(if last.is_empty() { first() } else { last })
            }
            WhenDown::NoData => Some(Vec::new()),
            WhenDown::ServFail => None,
        }
    }

    /// The addresses found up by the latest round that found any up.
    fn up_last(&self, rec: &DynRec, name: &Name) -> Vec<Record> {
        let up_at = |index: usize| self.addresses[index].up_at.load(Ordering::Relaxed);
        match (0..self.addresses.len()).map(up_at).max() {
            None | Some(0) => Vec::new(),
            Some(latest) => rec.records(name, |index| up_at(index) == latest),
        }
    }

    fn probe_if_due(self: &Arc<Self>, now: u64) {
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
        if let Some(prober) = prober() {
            let _ = prober.send(Round {
                probes: Arc::clone(self),
                at: now,
            });
        }
    }

    fn settle(&self, index: usize, up: bool, round: u64) {
        if let Some(previous) = self.record(index, up, round) {
            self.report(index, previous, up);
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

    fn report(&self, index: usize, previous: u64, up: bool) {
        let target = self.addresses[index].target;
        let was_up = previous & UP != 0;
        if up && previous != 0 && !was_up {
            onetdns_core::info!(
                event = "dynamic_records.address_up",
                name = %self.name,
                address = %target.ip(),
                port = target.port(),
                "A dynamic record address accepts health check connections again"
            );
        } else if !up && (previous == 0 || was_up) {
            onetdns_core::warn!(
                event = "dynamic_records.address_down",
                name = %self.name,
                address = %target.ip(),
                port = target.port(),
                "A dynamic record address did not accept the health check connection"
            );
        }
    }
}

/// A round of probes a query started, one for each address of a record. A record starts one at
/// most every `PROBE_AFTER`, so the configuration bounds how many wait.
struct Round {
    probes: Arc<Probes>,
    /// When it started, as `Probes::round` holds it.
    at: u64,
}

/// A probe whose connect is in flight.
struct Connecting {
    probes: Arc<Probes>,
    index: usize,
    round: u64,
    socket: TcpStream,
    until: Instant,
}

impl Connecting {
    /// Up once the connect succeeds, down once it fails or runs out of time; None meanwhile.
    fn result(&self, ready: bool, now: Instant) -> Option<bool> {
        if ready {
            match onetdns_core::tcp::connect_done(&self.socket) {
                Ok(true) => return Some(true),
                Ok(false) => {}
                Err(_) => return Some(false),
            }
        }
        (now >= self.until).then_some(false)
    }
}

/// Started on first use; None when its thread could not start.
fn prober() -> Option<&'static mpsc::Sender<Round>> {
    static ROUNDS: OnceLock<Option<mpsc::Sender<Round>>> = OnceLock::new();
    ROUNDS
        .get_or_init(|| {
            let (rounds, waiting) = mpsc::channel();
            match std::thread::Builder::new()
                .name("onetdns-health-probe".into())
                .spawn(move || probe(&waiting))
            {
                Ok(_) => Some(rounds),
                Err(error) => {
                    onetdns_core::warn!(event = "dynamic_records.probe_worker_start_failed", %error, "Could not start the health check thread for dynamic records; their addresses are answered as if up");
                    None
                }
            }
        })
        .as_ref()
}

/// Waits on every connect in flight at once, so probing takes one thread however many addresses
/// the records list.
fn probe(rounds: &mpsc::Receiver<Round>) {
    let mut connecting = Vec::new();
    let mut poll = PacedPoll::default();
    loop {
        if connecting.is_empty() {
            let Ok(round) = rounds.recv() else {
                return;
            };
            start(round, &mut connecting);
        }
        for round in rounds.try_iter() {
            start(round, &mut connecting);
        }
        let Some(until) = connecting.iter().map(|connect| connect.until).min() else {
            continue;
        };
        // A round arriving during the wait starts when it ends, at most PROBE_TIMEOUT later.
        let sockets = connecting
            .iter()
            .map(|connect| (&connect.socket as &dyn AsSocket, Interest::Write));
        if let Err(error) = poll.wait(sockets, until.saturating_duration_since(Instant::now())) {
            onetdns_core::debug!(event = "dynamic_records.probe_wait_failed", %error, "Could not wait on the health check connections; checking each once their time is up");
        }
        let now = Instant::now();
        let mut position = 0;
        connecting.retain(|connect| {
            let ready = poll.ready(position);
            position += 1;
            let Some(up) = connect.result(ready, now) else {
                return true;
            };
            connect.probes.settle(connect.index, up, connect.round);
            false
        });
    }
}

/// The records set how many probes run at once, so their sockets take no upstream socket place. An
/// address the host had no socket for keeps its last result.
fn start(round: Round, connecting: &mut Vec<Connecting>) {
    let until = Instant::now() + PROBE_TIMEOUT;
    let mut skipped = 0usize;
    for (index, probe) in round.probes.addresses.iter().enumerate() {
        let any = if probe.target.is_ipv4() {
            IpAddr::from(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        };
        match onetdns_core::tcp::start_connect(probe.target, (any, 0).into()) {
            Ok(socket) => connecting.push(Connecting {
                probes: Arc::clone(&round.probes),
                index,
                round: round.at,
                socket,
                until,
            }),
            Err(error) if upstream::host_out_of_sockets(&error) => skipped += 1,
            Err(_) => round.probes.settle(index, false, round.at),
        }
    }
    if skipped > 0 {
        onetdns_core::warn!(
            event = "dynamic_records.probe_skipped",
            name = %round.probes.name,
            skipped,
            "The host had no socket for some health checks; those addresses keep their last result"
        );
    }
}

fn random_u64() -> u64 {
    u64::from_le_bytes(onetdns_core::ephemeral_random_array())
}

fn uptime_ns() -> u64 {
    u64::try_from(onetdns_core::uptime().as_nanos()).unwrap_or(u64::MAX) & !UP
}

pub struct DynamicRecordLayer {
    inner: Arc<dyn Resolver>,
    records: HashMap<Vec<u8>, Vec<DynRec>>,
}

impl DynamicRecordLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        cfg: &[onetdns_config::DynamicRecord],
        health: &HealthChecks,
    ) -> Result<Self, String> {
        let mut records: HashMap<Vec<u8>, Vec<DynRec>> = HashMap::new();
        for (index, r) in cfg.iter().enumerate() {
            let record = dyn_rec(index, r, health)?;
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

fn dyn_rec(
    index: usize,
    r: &onetdns_config::DynamicRecord,
    health: &HealthChecks,
) -> Result<DynRec, String> {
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
    let pick = match r.mode.as_str() {
        "random" => Pick::Random,
        "weighted" => Pick::Weighted(values.iter().map(|(_, w)| u64::from(*w)).sum()),
        "round_robin" => Pick::RoundRobin(AtomicUsize::new(0)),
        "failover" if r.probe_port == 0 => Pick::Every,
        "failover" => Pick::Failover(Arc::new(Probes {
            name: r.name.clone(),
            when_down: r.when_down,
            round: AtomicU64::new(0),
            addresses: health.probes(
                values
                    .iter()
                    .map(|&(address, _)| SocketAddr::new(address, r.probe_port)),
            ),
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
        match rec.answer(&q.name) {
            Some(records) => ResolveOutcome::Response(answer_message(
                req.header.id,
                q.name.clone(),
                rec.qtype,
                records,
            )),
            None => ResolveOutcome::Failure(ResolveFailure::Permanent(None)),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/dynamic_record.rs"]
mod tests;
