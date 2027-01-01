use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::poll::{AsSocket, Interest, PollSet, Waker};
use onetdns_core::signal::Signal;
use onetdns_core::tcp::INITIAL_TIMEOUT;
use onetdns_core::MutexExt;

use super::tsig::TsigKeys;
use super::window::Window;

#[derive(Clone)]
struct NotifyRuntimeTarget {
    address: std::net::SocketAddr,
    tsig_key: Option<Arc<onetdns_dnssec::tsig::TsigKey>>,
}

#[derive(Clone, Copy)]
struct NotifyRetryPolicy {
    initial: Duration,
    retransmissions: u8,
}

impl Default for NotifyRetryPolicy {
    fn default() -> Self {
        Self {
            initial: INITIAL_TIMEOUT,
            retransmissions: 5,
        }
    }
}

#[derive(Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
/// By address: a reload replaces the list while notifications are still outstanding.
struct NotifyJobKey {
    origin: Vec<u8>,
    target: std::net::SocketAddr,
}

struct NotifyJob {
    origin: onetdns_proto::Name,
    serial: u32,
    /// When the first change it reports was queued.
    queued: Instant,
}

#[derive(Default)]
struct NotifyQueue {
    jobs: HashMap<NotifyJobKey, NotifyJob>,
    /// Set by the worker each time it takes the jobs; whoever queues next wakes it.
    waker: Option<Arc<Waker>>,
}

#[derive(Clone, Default)]
pub struct NotifySender {
    queue: Arc<Mutex<NotifyQueue>>,
    targets: Arc<onetdns_core::SnapshotCell<Vec<NotifyRuntimeTarget>>>,
}

impl NotifySender {
    pub fn replace_targets(&self, targets: NotifyTargets) {
        self.targets.store(Arc::new(targets.0));
    }

    pub fn enqueue(&self, origin: &onetdns_proto::Name, serial: u32) {
        let targets = self.targets.load();
        if targets.is_empty() {
            return;
        }
        let origin_key = origin.canonical_key();
        let queued = Instant::now();
        let mut queue = self.queue.lock_recover();
        for target in targets.iter() {
            queue
                .jobs
                .entry(NotifyJobKey {
                    origin: origin_key.clone(),
                    target: target.address,
                })
                .and_modify(|job| job.serial = serial)
                .or_insert_with(|| NotifyJob {
                    origin: origin.clone(),
                    serial,
                    queued,
                });
        }
        let waker = queue.waker.take();
        drop(queue);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// Resent as is, so the answer to any copy matches its MAC.
struct NotifyRequest {
    wire: Vec<u8>,
    signed: Option<(Arc<onetdns_dnssec::tsig::TsigKey>, Vec<u8>)>,
}

struct OutstandingNotify {
    origin: onetdns_proto::Name,
    serial: u32,
    id: u16,
    /// None until it is first tried.
    request: Option<NotifyRequest>,
    transmissions: u8,
    sent: Option<Instant>,
    next_send: Instant,
    /// Given up once unanswered for its timeout, so a lost one does not hold back the rest.
    windowed: bool,
}

impl OutstandingNotify {
    fn new(origin: onetdns_proto::Name, serial: u32, next_send: Instant) -> Self {
        Self {
            origin,
            serial,
            id: u16::from_ne_bytes(onetdns_core::random_array()),
            request: None,
            transmissions: 0,
            sent: None,
            next_send,
            windowed: false,
        }
    }

    /// Signed again when the target's key changed, and its resends start over.
    fn request(&mut self, target: &NotifyRuntimeTarget) -> Result<&[u8], String> {
        let request = match self.request.take() {
            Some(request)
                if request.signed.as_ref().map(|(key, _)| key) == target.tsig_key.as_ref() =>
            {
                request
            }
            stale => {
                if stale.is_some() {
                    self.transmissions = 0;
                }
                notify_request(&self.origin, self.id, target)?
            }
        };
        Ok(&self.request.insert(request).wire)
    }
}

/// Changes in quick succession go out as one notification.
const NOTIFY_COALESCE_DELAY: Duration = Duration::from_millis(20);

fn notify_request(
    origin: &onetdns_proto::Name,
    id: u16,
    target: &NotifyRuntimeTarget,
) -> Result<NotifyRequest, String> {
    use onetdns_proto::{DnsClass, Message, Question, RecordType};
    let mut message = Message::default();
    message.header.id = id;
    message.header.opcode = 4;
    message.header.authoritative = true;
    message.questions.push(Question {
        name: origin.clone(),
        qtype: RecordType::SOA,
        qclass: DnsClass::IN,
    });
    let signed = target
        .tsig_key
        .as_ref()
        .map(|key| {
            onetdns_dnssec::tsig::sign_message(&mut message, key, onetdns_core::unix_now(), None)
                .map(|mac| (key.clone(), mac))
                .map_err(|error| error.to_string())
        })
        .transpose()?;
    let wire = message.try_encode().map_err(|error| error.to_string())?;
    Ok(NotifyRequest { wire, signed })
}

fn find_target(
    targets: &[NotifyRuntimeTarget],
    address: std::net::SocketAddr,
) -> Option<&NotifyRuntimeTarget> {
    targets.iter().find(|target| target.address == address)
}

#[derive(Debug, PartialEq)]
enum NotifyAnswer {
    Acknowledged,
    /// RFC 1996: this ends the notification.
    NotImplemented,
    /// Resending cannot fix it.
    ClocksApart(onetdns_dnssec::tsig::TsigError),
}

/// Source and ID come first, so a forged packet costs at most one verification.
fn notify_ack(
    wire: &[u8],
    source: std::net::SocketAddr,
    key: &NotifyJobKey,
    outstanding: &OutstandingNotify,
) -> Option<NotifyAnswer> {
    use onetdns_proto::{DnsClass, Message, RecordType, ResponseCode};
    if source != key.target || wire.get(..2) != Some(&outstanding.id.to_be_bytes()[..]) {
        return None;
    }
    let message = match &outstanding.request.as_ref()?.signed {
        Some((tsig_key, request_mac)) => {
            match onetdns_dnssec::tsig::verify_wire(
                wire,
                tsig_key,
                onetdns_core::unix_now(),
                Some(request_mac),
            ) {
                Ok((stripped, _)) => Message::parse(&stripped).ok()?,
                Err(error @ onetdns_dnssec::tsig::TsigError::BadTime { .. }) => {
                    return Some(NotifyAnswer::ClocksApart(error));
                }
                Err(_) => return None,
            }
        }
        None => Message::parse(wire).ok()?,
    };
    let header = &message.header;
    if !header.response || header.id != outstanding.id || header.opcode != 4 {
        return None;
    }
    if header.rcode == ResponseCode::NotImp.0 {
        return Some(NotifyAnswer::NotImplemented);
    }
    let [question] = message.questions.as_slice() else {
        return None;
    };
    (header.authoritative
        && question.name.eq_ignore_case(&outstanding.origin)
        && question.qtype == RecordType::SOA
        && question.qclass == DnsClass::IN)
        .then_some(NotifyAnswer::Acknowledged)
}

fn family(address: std::net::SocketAddr) -> usize {
    usize::from(address.is_ipv6())
}

#[derive(Default)]
struct Lane {
    window: Window,
    /// The burst its window paces.
    burst: usize,
    outstanding: usize,
    order: VecDeque<Vec<u8>>,
    /// By origin, each once in `order`.
    waiting: HashMap<Vec<u8>, NotifyJob>,
}

#[derive(Default)]
struct Outbox {
    jobs: HashMap<NotifyJobKey, OutstandingNotify>,
    due: std::collections::BTreeSet<(Instant, NotifyJobKey)>,
    by_reply: HashMap<(std::net::SocketAddr, u16), Vec<NotifyJobKey>>,
    /// IPv4 first, then IPv6.
    families: [usize; 2],
    /// Dropped once empty, so a target's window starts over after it falls idle.
    lanes: HashMap<std::net::SocketAddr, Lane>,
}

impl Outbox {
    /// One already sent may have reached the target before the change, so it goes out anew.
    fn queue(&mut self, key: NotifyJobKey, job: NotifyJob) {
        if let Some(outstanding) = self.jobs.get_mut(&key) {
            if outstanding.sent.is_none() {
                outstanding.serial = job.serial;
                return;
            }
            self.remove(&key);
        }
        let lane = self.lanes.entry(key.target).or_default();
        match lane.waiting.entry(key.origin) {
            std::collections::hash_map::Entry::Occupied(mut waiting) => {
                waiting.get_mut().serial = job.serial;
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                lane.order.push_back(slot.key().clone());
                slot.insert(job);
            }
        }
    }

    fn admit(&mut self, targets: &[NotifyRuntimeTarget], initial: Duration) {
        let mut admitted = Vec::new();
        for (&address, lane) in &mut self.lanes {
            if find_target(targets, address).is_none() {
                lane.order.clear();
                lane.waiting.clear();
                continue;
            }
            lane.burst = lane.burst.max(lane.window.in_flight() + lane.order.len());
            let within = lane.window.timeout(initial);
            let room = lane.window.room(lane.burst, within);
            for origin in lane.order.drain(..room.min(lane.order.len())) {
                if let Some(job) = lane.waiting.remove(&origin) {
                    let key = NotifyJobKey {
                        origin,
                        target: address,
                    };
                    admitted.push((key, job));
                }
            }
        }
        for (key, job) in admitted {
            let next_send = job.queued + NOTIFY_COALESCE_DELAY;
            self.insert(
                key,
                OutstandingNotify::new(job.origin, job.serial, next_send),
            );
        }
        self.lanes
            .retain(|_, lane| lane.outstanding > 0 || !lane.order.is_empty());
    }

    fn insert(&mut self, key: NotifyJobKey, mut job: OutstandingNotify) {
        self.remove(&key);
        let lane = self.lanes.entry(key.target).or_default();
        lane.window.departed();
        job.windowed = true;
        lane.outstanding += 1;
        self.families[family(key.target)] += 1;
        self.due.insert((job.next_send, key.clone()));
        self.by_reply
            .entry((key.target, job.id))
            .or_default()
            .push(key.clone());
        self.jobs.insert(key, job);
    }

    fn remove(&mut self, key: &NotifyJobKey) -> Option<OutstandingNotify> {
        self.take(key, None)
    }

    /// Only one sent once times the round trip (Karn's rule).
    fn answer(&mut self, key: &NotifyJobKey, at: Instant) -> Option<OutstandingNotify> {
        self.take(key, Some(at))
    }

    fn take(&mut self, key: &NotifyJobKey, answered: Option<Instant>) -> Option<OutstandingNotify> {
        let job = self.jobs.remove(key)?;
        self.families[family(key.target)] -= 1;
        self.due.remove(&(job.next_send, key.clone()));
        if let std::collections::hash_map::Entry::Occupied(mut keys) =
            self.by_reply.entry((key.target, job.id))
        {
            keys.get_mut().retain(|candidate| candidate != key);
            if keys.get().is_empty() {
                keys.remove();
            }
        }
        if let Some(lane) = self.lanes.get_mut(&key.target) {
            lane.outstanding -= 1;
            if job.windowed {
                lane.window.landed(
                    answered
                        .zip(job.sent)
                        .map(|(at, sent)| at.saturating_duration_since(sent)),
                );
            }
        }
        Some(job)
    }

    fn next_due(&self) -> Option<Instant> {
        self.due.first().map(|(at, _)| *at)
    }

    fn send_due(
        &mut self,
        now: Instant,
        initial: Duration,
        mut send: impl FnMut(&NotifyJobKey, &mut OutstandingNotify, Duration) -> Option<Instant>,
    ) {
        let mut later = Vec::new();
        while self.due.first().is_some_and(|(at, _)| *at <= now) {
            let Some((_, key)) = self.due.pop_first() else {
                break;
            };
            let Some(job) = self.jobs.get_mut(&key) else {
                continue;
            };
            let lane = self.lanes.entry(key.target).or_default();
            if let Some(sent) = job.sent {
                lane.window
                    .expired(now.saturating_duration_since(sent), initial);
                if std::mem::take(&mut job.windowed) {
                    lane.window.lost(sent, now);
                }
            }
            match send(&key, job, lane.window.timeout(initial)) {
                Some(at) => {
                    job.next_send = at;
                    later.push((at, key));
                }
                None => {
                    self.remove(&key);
                }
            }
        }
        // Put back after the loop, so a job due again by `now` waits for the next round.
        self.due.extend(later);
    }

    fn answered(
        &self,
        wire: &[u8],
        source: std::net::SocketAddr,
    ) -> Option<(NotifyJobKey, NotifyAnswer)> {
        let id = u16::from_be_bytes([*wire.first()?, *wire.get(1)?]);
        self.by_reply.get(&(source, id))?.iter().find_map(|key| {
            let outstanding = self.jobs.get(key).filter(|job| job.sent.is_some())?;
            notify_ack(wire, source, key, outstanding).map(|answer| (key.clone(), answer))
        })
    }
}

/// At most one datagram per notification in flight, so a flood cannot hold up sending.
fn receive_notify_acks(socket: &std::net::UdpSocket, outbox: &mut Outbox, now: Instant) {
    let mut wire = [0u8; 65_535];
    for _ in 0..outbox.jobs.len() {
        let (length, source) = match socket.recv_from(&mut wire) {
            Ok(received) => received,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => {
                onetdns_core::warn!(event = "authority.notify_receive_failed", %error, "No ACK received for DNS NOTIFY");
                break;
            }
        };
        let Some((job_key, answer)) = outbox.answered(&wire[..length], source) else {
            continue;
        };
        let Some(done) = outbox.answer(&job_key, now) else {
            continue;
        };
        let (zone, serial, target) = (done.origin.to_ascii_lower(), done.serial, job_key.target);
        match answer {
            NotifyAnswer::Acknowledged => {
                onetdns_core::info!(event = "authority.notify_acknowledged", zone = %zone, serial, %target, transmissions = done.transmissions, "DNS NOTIFY acknowledged");
            }
            NotifyAnswer::NotImplemented => {
                onetdns_core::warn!(event = "authority.notify_not_implemented", zone = %zone, serial, %target, "The DNS NOTIFY target does not implement NOTIFY; not resending");
            }
            NotifyAnswer::ClocksApart(error) => {
                onetdns_core::warn!(event = "authority.notify_tsig_time_failed", zone = %zone, serial, %target, %error, "DNS NOTIFY failed the TSIG time check; not resending");
            }
        }
    }
}

/// Opened with `udp::bind`, so an ICMP error from one target does not block the others.
#[derive(Default)]
struct NotifySockets([Option<std::net::UdpSocket>; 2]);

impl NotifySockets {
    fn open(&self) -> impl Iterator<Item = &std::net::UdpSocket> {
        self.0.iter().flatten()
    }

    fn for_target(
        &mut self,
        address: std::net::SocketAddr,
    ) -> std::io::Result<&std::net::UdpSocket> {
        let slot = &mut self.0[family(address)];
        let socket = match slot.take() {
            Some(socket) => socket,
            None => {
                let any = if address.is_ipv6() {
                    std::net::IpAddr::from(std::net::Ipv6Addr::UNSPECIFIED)
                } else {
                    std::net::IpAddr::from(std::net::Ipv4Addr::UNSPECIFIED)
                };
                let socket = onetdns_core::udp::bind((any, 0))?;
                socket.set_nonblocking(true)?;
                socket
            }
        };
        Ok(&*slot.insert(socket))
    }

    fn close_idle(&mut self, outbox: &Outbox) {
        for (slot, &jobs) in self.0.iter_mut().zip(&outbox.families) {
            if jobs == 0 {
                *slot = None;
            }
        }
    }
}

/// A try that fails counts as one, so none waits without a time it comes due.
fn send_notification(
    sockets: &mut NotifySockets,
    targets: &[NotifyRuntimeTarget],
    policy: NotifyRetryPolicy,
    now: Instant,
    job_key: &NotifyJobKey,
    outstanding: &mut OutstandingNotify,
    timeout: Duration,
) -> Option<Instant> {
    let target = find_target(targets, job_key.target)?;
    let address = target.address;
    if outstanding.transmissions > policy.retransmissions {
        onetdns_core::warn!(event = "authority.notify_timeout", zone = %outstanding.origin.to_ascii_lower(), serial = outstanding.serial, target = %address, transmissions = outstanding.transmissions, "DNS NOTIFY expired without an ACK");
        return None;
    }
    let sent = outstanding
        .request(target)
        .map_err(std::io::Error::other)
        .and_then(|wire| sockets.for_target(address)?.send_to(wire, address));
    Some(match sent {
        Ok(_) => {
            outstanding.transmissions += 1;
            outstanding.sent = Some(now);
            onetdns_core::info!(event = "authority.notify_sent", zone = %outstanding.origin.to_ascii_lower(), serial = outstanding.serial, target = %address, transmission = outstanding.transmissions, "Sent DNS NOTIFY");
            now + timeout
        }
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            now + Duration::from_millis(10)
        }
        Err(error) => {
            outstanding.transmissions += 1;
            onetdns_core::warn!(event = "authority.notify_send_failed", zone = %outstanding.origin.to_ascii_lower(), target = %address, transmission = outstanding.transmissions, %error, "Failed to send DNS NOTIFY");
            now + timeout
        }
    })
}

/// Answers first, so a worker that wakes late does not resend what was answered.
fn notify_round(
    outbox: &mut Outbox,
    sockets: &mut NotifySockets,
    jobs: HashMap<NotifyJobKey, NotifyJob>,
    targets: &[NotifyRuntimeTarget],
    policy: NotifyRetryPolicy,
) {
    let now = Instant::now();
    for socket in sockets.open() {
        receive_notify_acks(socket, outbox, now);
    }
    for (job_key, job) in jobs {
        if find_target(targets, job_key.target).is_some() {
            outbox.queue(job_key, job);
        }
    }
    let mut send = |job_key: &NotifyJobKey, outstanding: &mut OutstandingNotify, timeout| {
        send_notification(sockets, targets, policy, now, job_key, outstanding, timeout)
    };
    outbox.send_due(now, policy.initial, &mut send);
    outbox.admit(targets, policy.initial);
    outbox.send_due(now, policy.initial, &mut send);
    sockets.close_idle(outbox);
}

fn spawn_notify_worker(
    targets: Vec<NotifyRuntimeTarget>,
    policy: NotifyRetryPolicy,
    shutdown: Arc<Signal>,
) -> std::io::Result<(NotifySender, std::thread::JoinHandle<()>)> {
    let waker = Arc::new(Waker::new()?);
    let queue = Arc::new(Mutex::new(NotifyQueue::default()));
    let targets = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(targets)));
    let sender = NotifySender {
        queue: queue.clone(),
        targets: targets.clone(),
    };
    let thread = std::thread::Builder::new()
        .name("dns-notify".into())
        .spawn(move || {
            let mut outbox = Outbox::default();
            let mut sockets = NotifySockets::default();
            let mut waiting = PollSet::default();
            let mut wait_failures = 0u64;
            while !shutdown.is_raised() {
                let jobs = {
                    let mut queue = queue.lock_recover();
                    queue.waker = Some(waker.clone());
                    std::mem::take(&mut queue.jobs)
                };
                notify_round(&mut outbox, &mut sockets, jobs, &targets.load(), policy);
                // Whatever opens room also ends this wait.
                let timeout = outbox.next_due().map_or(Duration::MAX, |due| {
                    due.saturating_duration_since(Instant::now())
                });
                let Ok(stop) = shutdown.socket() else {
                    continue;
                };
                let open = sockets.open().map(|socket| socket as &dyn AsSocket);
                let watched = [waker.socket() as &dyn AsSocket, stop]
                    .into_iter()
                    .chain(open)
                    .map(|socket| (socket, Interest::Read));
                match waiting.wait(watched, timeout) {
                    Ok(()) if waiting.ready(0) => waker.clear(),
                    Ok(()) => {}
                    Err(error) => {
                        wait_failures += 1;
                        if wait_failures.is_power_of_two() {
                            onetdns_core::warn!(event = "authority.notify_wait_failed", %error, failures = wait_failures, "Could not wait on the DNS NOTIFY sockets; checking them on a timer instead");
                        }
                    }
                }
            }
        })?;
    Ok((sender, thread))
}

pub(crate) fn start_notify_dispatcher(
    configured: &[onetdns_config::NotifyTarget],
    tsig_keys: &TsigKeys,
    shutdown: Arc<Signal>,
) -> std::io::Result<(NotifySender, std::thread::JoinHandle<()>)> {
    let targets = notify_runtime_targets(configured, tsig_keys)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    spawn_notify_worker(targets, NotifyRetryPolicy::default(), shutdown)
}

pub struct NotifyTargets(Vec<NotifyRuntimeTarget>);

impl NotifyTargets {
    /// Fails on an unknown TSIG key, or that target would get unsigned notifications.
    pub fn from_config(
        configured: &[onetdns_config::NotifyTarget],
        tsig_keys: &TsigKeys,
    ) -> Result<Self, String> {
        notify_runtime_targets(configured, tsig_keys).map(Self)
    }
}

fn notify_runtime_targets(
    configured: &[onetdns_config::NotifyTarget],
    tsig_keys: &TsigKeys,
) -> Result<Vec<NotifyRuntimeTarget>, String> {
    configured
        .iter()
        .map(|target| {
            let tsig_key = match &target.tsig_key {
                Some(name) => Some(tsig_keys.find(Some(name)).cloned().ok_or_else(|| {
                    format!(
                        "Could not find TSIG key '{}' for NOTIFY target '{}'",
                        name, target.address
                    )
                })?),
                None => None,
            };
            Ok(NotifyRuntimeTarget {
                address: target.address,
                tsig_key,
            })
        })
        .collect()
}

#[cfg(any(test, feature = "testing"))]
#[path = "../tests/unit/notify/testing.rs"]
mod testing;
#[cfg(test)]
#[path = "../tests/unit/notify.rs"]
mod tests;
