use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use onetdns_config::WhenDown;
use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::log::sampled;
use onetdns_core::poll::{Interest, Mailbox, Poller, Ready, Watch, WAITER};
use onetdns_core::slab::Slab;
use onetdns_core::timers::Timers;
use onetdns_core::{tcp, upstream, MutexExt};
use onetdns_proto::{Message, Name, RData, Record, RecordType};

use super::{answer_message, configured_name_key};
use crate::outcome::{ResolveFailure, ResolveOutcome};

const PROBE_AFTER: Duration = Duration::from_secs(5);
/// RFC 6298 resends a lost SYN after 1 s, so this survives one loss.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const UP: u64 = 1 << 63;

struct DynRec {
    qtype: RecordType,
    ttl: u32,
    values: Box<[(IpAddr, u32)]>,
    pick: Pick,
}

enum Pick {
    Random,
    Weighted(u64),
    RoundRobin(AtomicUsize),
    Every,
    Failover(Arc<Probes>),
}

impl DynRec {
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

/// Atomics, so queries never wait on each other or on the probes.
struct Probes {
    name: String,
    when_down: WhenDown,
    round: AtomicU64,
    addresses: Box<[Arc<Probe>]>,
}

/// Outlives chain builds, or an address found down would count as up again.
#[derive(Default)]
pub struct HealthChecks {
    targets: Mutex<HashMap<SocketAddr, Weak<Probe>>>,
}

impl HealthChecks {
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

/// Nanoseconds of uptime, taken when the round started.
struct Probe {
    target: SocketAddr,
    last: AtomicU64,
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
    /// Queries never wait for a probe.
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
        match Prober::running() {
            Ok(rounds) => rounds.post(Round {
                probes: Arc::clone(self),
                at: now,
            }),
            Err(error) => {
                static FAILED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&FAILED) {
                    onetdns_core::warn!(event = "dynamic_records.probe_worker_start_failed", count = count, %error, "Could not start the health check thread for dynamic records; their addresses keep their last result");
                }
            }
        }
    }

    fn settle(&self, index: usize, up: bool, round: u64) {
        if let Some(previous) = self.record(index, up, round) {
            self.report(index, previous, up);
        }
    }

    /// Keeps a later round's result.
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

/// At most one a record in `PROBE_AFTER`, so the configuration bounds how many wait.
struct Round {
    probes: Arc<Probes>,
    at: u64,
}

struct Connecting {
    _watch: Watch,
    socket: TcpStream,
    probes: Arc<Probes>,
    index: usize,
    round: u64,
    until: Instant,
}

struct Prober {
    rounds: Arc<Mailbox<Round>>,
    _posted: Watch,
    poller: Poller,
    connecting: Slab<Connecting>,
    timers: Timers,
}

impl Prober {
    fn running() -> io::Result<Arc<Mailbox<Round>>> {
        static RUNNING: Mutex<Weak<Mailbox<Round>>> = Mutex::new(Weak::new());
        let mut running = RUNNING.lock_recover();
        if let Some(rounds) = running.upgrade() {
            return Ok(rounds);
        }
        let prober = Self::new()?;
        let rounds = prober.rounds.clone();
        std::thread::Builder::new()
            .name("onetdns-health-probe".into())
            .spawn(move || prober.run())?;
        *running = Arc::downgrade(&rounds);
        Ok(rounds)
    }

    fn new() -> io::Result<Self> {
        let (rounds, poller) = (Arc::new(Mailbox::new()?), Poller::new()?);
        let mut posted = Watch::default();
        posted.follow(&poller, rounds.waker(), Interest::Read, WAITER)?;
        Ok(Self {
            rounds,
            _posted: posted,
            poller,
            connecting: Slab::default(),
            timers: Timers::default(),
        })
    }

    fn run(mut self) {
        let mut ready = Vec::new();
        loop {
            let due = self.timers.next_due();
            let left = due.map(|at| at.saturating_duration_since(Instant::now()));
            if let Err(error) = self.poller.wait(&mut ready, left) {
                onetdns_core::debug!(event = "dynamic_records.probe_wait_failed", %error, "Could not wait on the health check connections; checking each once their time is up");
                std::thread::sleep(ACCEPT_RETRY);
            }
            self.turn(&ready, Instant::now());
        }
    }

    fn turn(&mut self, ready: &[Ready], now: Instant) {
        for event in ready {
            if event.tag == WAITER {
                let mut rounds = Vec::new();
                self.rounds.collect(&mut rounds);
                rounds.into_iter().for_each(|round| self.start(round, now));
            } else {
                self.check(event.tag as usize, now);
            }
        }
        while let Some(slot) = self.timers.due(now) {
            self.check(slot, now);
        }
    }

    /// These take no upstream place, as the configuration bounds them.
    fn start(&mut self, round: Round, now: Instant) {
        let until = now + PROBE_TIMEOUT;
        let mut skipped = 0usize;
        for (index, probe) in round.probes.addresses.iter().enumerate() {
            let any = if probe.target.is_ipv4() {
                IpAddr::from(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::from(Ipv6Addr::UNSPECIFIED)
            };
            let (slot, mut watch) = (self.connecting.vacant(), Watch::default());
            let mut follow = |socket: &TcpStream| {
                let followed = watch.follow(&self.poller, socket, Interest::Write, slot as u32);
                followed.is_ok()
            };
            match tcp::start_connect(probe.target, (any, 0).into()) {
                Ok(socket) if follow(&socket) => {
                    self.connecting.insert(Connecting {
                        _watch: watch,
                        socket,
                        probes: Arc::clone(&round.probes),
                        index,
                        round: round.at,
                        until,
                    });
                    self.timers.arm(slot, until);
                }
                Err(error) if !upstream::host_out_of_sockets(&error) => {
                    round.probes.settle(index, false, round.at);
                }
                _ => skipped += 1,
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

    fn check(&mut self, slot: usize, now: Instant) {
        let Some(Connecting { socket, until, .. }) = self.connecting.get_mut(slot) else {
            return;
        };
        let done = tcp::connect_done(socket);
        if matches!(done, Ok(false)) && now < *until {
            return self.timers.arm(slot, *until);
        }
        if let Some(ended) = self.connecting.remove(slot) {
            let up = matches!(done, Ok(true));
            ended.probes.settle(ended.index, up, ended.round);
        }
    }
}

fn random_u64() -> u64 {
    u64::from_le_bytes(onetdns_core::ephemeral_random_array())
}

fn uptime_ns() -> u64 {
    u64::try_from(onetdns_core::uptime().as_nanos()).unwrap_or(u64::MAX) & !UP
}

pub struct DynamicRecordLayer {
    records: HashMap<Vec<u8>, Vec<DynRec>>,
}

impl DynamicRecordLayer {
    pub fn new(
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
        Ok(DynamicRecordLayer { records })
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

impl DynamicRecordLayer {
    fn record(&self, key: &[u8], qtype: RecordType) -> Option<&DynRec> {
        let records = self.records.get(key)?;
        records.iter().find(|record| record.qtype == qtype)
    }

    pub(crate) fn takes(&self, key: &[u8], qtype: RecordType) -> bool {
        self.record(key, qtype).is_some()
    }

    pub(crate) fn answer(&self, req: &Message) -> Option<ResolveOutcome> {
        let q = req.question.as_ref()?;
        let mut key = [0u8; 255];
        let rec = self.record(q.name.canonical_key_into(&mut key)?, q.qtype)?;
        Some(match rec.answer(&q.name) {
            Some(records) => ResolveOutcome::Response(answer_message(
                req.header.id,
                q.name.clone(),
                rec.qtype,
                records,
            )),
            None => ResolveOutcome::Failure(ResolveFailure::Permanent(None)),
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/layers/dynamic_record.rs"]
mod tests;
