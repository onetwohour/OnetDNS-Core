//! Sends NOTIFY to secondaries when a zone changes, and resends until answered.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::poll::{AsSocket, Interest};
use onetdns_core::MutexExt;

use super::tsig::TsigKeys;
use super::window::{Window, INITIAL_TIMEOUT};
use crate::threads::SHUTDOWN_POLL;

#[derive(Clone)]
struct NotifyRuntimeTarget {
    address: std::net::SocketAddr,
    tsig_key: Option<Arc<onetdns_dnssec::tsig::TsigKey>>,
}

#[derive(Clone, Copy)]
struct NotifyRetryPolicy {
    /// The resend timeout until an answer has timed the target's round trip.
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
/// By address rather than list position: a reload replaces the list while notifications are
/// still outstanding, and config validation keeps addresses unique.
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
    /// The worker's bell, set each time it takes the jobs; whoever queues a job next rings it.
    bell: Option<std::net::SocketAddr>,
}

#[derive(Clone)]
pub(crate) struct NotifySender {
    queue: Arc<Mutex<NotifyQueue>>,
    /// Swapped on config change.
    targets: Arc<onetdns_core::SnapshotCell<Vec<NotifyRuntimeTarget>>>,
}

impl NotifySender {
    pub(crate) fn replace_targets(&self, targets: NotifyTargets) {
        self.targets.store(Arc::new(targets.0));
    }

    /// Notifications for one zone and target are merged. With no target, nothing is queued and the
    /// worker sleeps on.
    pub(crate) fn enqueue(&self, origin: &onetdns_proto::Name, serial: u32) {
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
        let bell = queue.bell.take();
        drop(queue);
        if let Some(bell) = bell {
            onetdns_core::poll::ring(bell);
        }
    }

    #[cfg(test)]
    /// Queues for one target and sends nothing, so a test can read what was queued.
    pub(crate) fn queue_only() -> Self {
        Self {
            queue: Arc::default(),
            targets: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![
                NotifyRuntimeTarget {
                    address: std::net::SocketAddr::from(([192, 0, 2, 1], 53)),
                    tsig_key: None,
                },
            ]))),
        }
    }

    #[cfg(test)]
    /// The zones queued and their serials, lowercase and sorted.
    pub(crate) fn queued(&self) -> Vec<(String, u32)> {
        let mut queued: Vec<(String, u32)> = self
            .queue
            .lock_recover()
            .jobs
            .values()
            .map(|job| (job.origin.to_ascii_lower(), job.serial))
            .collect();
        queued.sort();
        queued
    }
}

/// A NOTIFY as it goes out. Resent as is, so the answer to any copy matches its MAC.
struct NotifyRequest {
    wire: Vec<u8>,
    /// The key it is signed with and its MAC, for checking the answer.
    signed: Option<(Arc<onetdns_dnssec::tsig::TsigKey>, Vec<u8>)>,
}

struct OutstandingNotify {
    origin: onetdns_proto::Name,
    serial: u32,
    id: u16,
    /// None until it is first tried.
    request: Option<NotifyRequest>,
    transmissions: u8,
    /// When it last went out; None until it has, and nothing answers it before.
    sent: Option<Instant>,
    next_send: Instant,
    /// Holds a place in its target's window until it went out and waited its timeout unanswered:
    /// it is likely lost then, and letting it go keeps it from holding back the notifications
    /// behind it for more than one resend timeout.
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

    /// What to send `target`. A target whose key changed takes no copy signed with the old one, so
    /// the message is signed again and its resends start over.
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

/// How a target answered a notification.
#[derive(Debug, PartialEq)]
enum NotifyAnswer {
    Acknowledged,
    /// The target does not implement NOTIFY, which ends the notification (RFC 1996).
    NotImplemented,
    /// The clocks are further apart than TSIG allows, which resending cannot fix.
    ClocksApart(onetdns_dnssec::tsig::TsigError),
}

/// Unchecked, any packet would count as an answer and stop the resends. None when `wire` does not
/// answer `outstanding`. Source and header ID come first, so a packet forged from a target's
/// address costs one verification, not one for each notification outstanding there. A signed
/// notification takes only an answer signed with the key it went out under.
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

/// Index of an address family: IPv4 first.
fn family(address: std::net::SocketAddr) -> usize {
    usize::from(address.is_ipv6())
}

/// One target's window, and the notifications waiting for room in it, oldest first.
#[derive(Default)]
struct Lane {
    window: Window,
    /// The most notifications it held at once since it last fell idle: the burst its window paces.
    burst: usize,
    /// Notifications out to it, in its window or resent; its window times their resends.
    outstanding: usize,
    order: VecDeque<Vec<u8>>,
    /// By origin, each once in `order`.
    waiting: HashMap<Vec<u8>, NotifyJob>,
}

/// Every notification the worker holds: waiting for room in its target's window, or in flight until
/// answered or given up. Answers and resends find theirs through an index, not a scan: one target's
/// window can hold thousands.
#[derive(Default)]
struct Outbox {
    jobs: HashMap<NotifyJobKey, OutstandingNotify>,
    /// Each job once, by when it is next due.
    due: std::collections::BTreeSet<(Instant, NotifyJobKey)>,
    /// By target and message ID, for matching answers.
    by_reply: HashMap<(std::net::SocketAddr, u16), Vec<NotifyJobKey>>,
    /// Jobs per address family, for opening and closing the sockets.
    families: [usize; 2],
    /// Dropped once empty, so a target's window starts over after it falls idle.
    lanes: HashMap<std::net::SocketAddr, Lane>,
}

impl Outbox {
    /// Takes a change to report: merged into a notification of the same zone and target that is
    /// still waiting or not yet sent, else queued behind the target's waiting ones. One already
    /// sent may have reached the target before the change, so the change goes out anew.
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

    /// Lets waiting notifications into their targets' windows as far as each has room, sized to
    /// send each target's burst within one resend timeout, and drops those waiting for a target a
    /// reload removed. Each goes out `NOTIFY_COALESCE_DELAY` after the first change it reports, or
    /// at once if it waited that long.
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

    /// Puts a notification in flight, holding a place in its target's window. Replaces any
    /// notification `key` had.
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

    /// Takes the notification out of flight unanswered.
    fn remove(&mut self, key: &NotifyJobKey) -> Option<OutstandingNotify> {
        self.take(key, None)
    }

    /// Takes the notification out of flight, answered at `at`. Only one sent once times its
    /// target's round trip: an answer to one resent could be to any of its copies (Karn's rule).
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

    /// Hands each notification due by `now` to `send`, with how long to wait for its answer, and
    /// gives up those `send` returns None for. One that went out and comes due went unanswered that
    /// long, which can back off its target's timeout, and it gives up its place in the window;
    /// `initial` is the timeout until an answer.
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

    /// The notification `wire` from `source` answers, and whether the answer holds. Nothing
    /// answers a notification not yet sent.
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

/// Reads at most one datagram for each notification in flight, the most one round can use, so a
/// flood of them cannot keep the worker from sending.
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

/// One socket per address family, open only while a notification of that family is in flight. One
/// socket talks to several targets, so it is opened with `onetdns_core::udp::bind`, which keeps an
/// ICMP error from one closed target from blocking the others' answers.
#[derive(Default)]
struct NotifySockets([Option<std::net::UdpSocket>; 2]);

impl NotifySockets {
    fn open(&self) -> impl Iterator<Item = &std::net::UdpSocket> {
        self.0.iter().flatten()
    }

    /// The socket for `address`'s family, opened if it is not.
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

    /// Closes the sockets of the families with nothing in flight.
    fn close_idle(&mut self, outbox: &Outbox) {
        for (slot, &jobs) in self.0.iter_mut().zip(&outbox.families) {
            if jobs == 0 {
                *slot = None;
            }
        }
    }
}

/// Sends `outstanding` if it may go again, and returns when it is next due, `timeout` later once
/// tried, or None to give it up. A try that fails counts as one: a notification never waits
/// without a time it comes due.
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

/// Collects answers that already arrived before anything is resent, so a worker that wakes late,
/// past a resend time, does not resend a notification already answered. Resends and give-ups free
/// their places before waiting notifications are let in, and those let in that are due go out in
/// the same round; those are new, so none is given up after the waiting ones are let in. Each
/// target's window is sized to send its burst within the target's resend timeout, the delay one
/// lost notification already costs. A target a reload removed is dropped when its notification
/// next comes due.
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

/// The worker waits on its bell and on the sockets with notifications in flight, until the next one
/// is due. With nothing in flight it holds only the bell, a loopback socket.
fn spawn_notify_worker(
    targets: Vec<NotifyRuntimeTarget>,
    policy: NotifyRetryPolicy,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<(NotifySender, std::thread::JoinHandle<()>)> {
    let bell = onetdns_core::poll::Bell::new()?;
    let queue = Arc::new(Mutex::new(NotifyQueue::default()));
    let targets = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(targets)));
    let sender = NotifySender {
        queue: queue.clone(),
        targets: targets.clone(),
    };
    let thread = std::thread::Builder::new()
        .name("dns-notify".into())
        .spawn(move || {
            let _sleeper = crate::threads::Sleeper::bell(bell.addr(), &[&shutdown]);
            let mut outbox = Outbox::default();
            let mut sockets = NotifySockets::default();
            let mut waiting = onetdns_core::poll::PollSet::default();
            let mut wait_failures = 0u64;
            while !shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                let jobs = {
                    let mut queue = queue.lock_recover();
                    queue.bell = Some(bell.addr());
                    std::mem::take(&mut queue.jobs)
                };
                notify_round(&mut outbox, &mut sockets, jobs, &targets.load(), policy);
                // A stop rings the bell. Room opens only on an answer, a resend, a give-up or a new
                // change, each of which ends the wait.
                let timeout = outbox.next_due().map_or(Duration::MAX, |due| {
                    due.saturating_duration_since(Instant::now())
                });
                let watched = std::iter::once(bell.socket())
                    .chain(sockets.open())
                    .map(|socket| (socket as &dyn AsSocket, Interest::Read));
                match waiting.wait(watched, timeout) {
                    Ok(()) if waiting.ready(0) => bell.drain(),
                    Ok(()) => {}
                    Err(error) => {
                        wait_failures += 1;
                        if wait_failures.is_power_of_two() {
                            onetdns_core::warn!(event = "authority.notify_wait_failed", %error, failures = wait_failures, "Could not wait on the DNS NOTIFY sockets; checking them on a timer instead");
                        }
                        // Without the wait the bell goes unheard, so the stop signal is polled.
                        std::thread::sleep(timeout.min(SHUTDOWN_POLL));
                    }
                }
            }
        })?;
    Ok((sender, thread))
}

pub(crate) fn start_notify_dispatcher(
    configured: &[onetdns_config::NotifyTarget],
    tsig_keys: &TsigKeys,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<(NotifySender, std::thread::JoinHandle<()>)> {
    let targets = notify_runtime_targets(configured, tsig_keys)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    spawn_notify_worker(targets, NotifyRetryPolicy::default(), shutdown)
}

/// Targets from the config, with each TSIG key already resolved.
pub(crate) struct NotifyTargets(Vec<NotifyRuntimeTarget>);

impl NotifyTargets {
    /// Fails when a target's TSIG key is not in the config; going ahead without it would send that
    /// target unsigned notifications.
    pub(crate) fn from_config(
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

#[cfg(test)]
mod tests;
