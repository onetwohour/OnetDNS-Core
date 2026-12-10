//! Sends NOTIFY to secondaries when a zone changes, and resends until answered.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_core::poll::{AsSocket, Interest};
use onetdns_core::MutexExt;

use super::tsig::TsigKeys;
use crate::threads::SHUTDOWN_POLL;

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
            initial: Duration::from_secs(1),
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
}

#[derive(Default)]
struct NotifyQueue {
    jobs: std::collections::HashMap<NotifyJobKey, NotifyJob>,
    /// The worker's bell, set each time it takes the jobs; whoever queues a job next rings it.
    bell: Option<std::net::SocketAddr>,
}

#[derive(Clone)]
pub(crate) struct NotifySender {
    /// None disables notifications.
    queue: Option<Arc<Mutex<NotifyQueue>>>,
    /// Swapped on config change.
    targets: Arc<onetdns_core::SnapshotCell<Vec<NotifyRuntimeTarget>>>,
}

impl NotifySender {
    #[cfg(test)]
    /// Sends nothing; for tests.
    pub(crate) fn disabled() -> Self {
        Self {
            queue: None,
            targets: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(Vec::new()))),
        }
    }

    pub(crate) fn replace_targets(&self, targets: NotifyTargets) {
        self.targets.store(Arc::new(targets.0));
    }

    /// Notifications for one zone and target are merged. With no target, nothing is queued and the
    /// worker sleeps on.
    pub(crate) fn enqueue(&self, origin: &onetdns_proto::Name, serial: u32) {
        let Some(queue) = &self.queue else {
            return;
        };
        let targets = self.targets.load();
        if targets.is_empty() {
            return;
        }
        let origin_key = origin.canonical_key();
        let mut queue = queue.lock_recover();
        for target in targets.iter() {
            queue.jobs.insert(
                NotifyJobKey {
                    origin: origin_key.clone(),
                    target: target.address,
                },
                NotifyJob {
                    origin: origin.clone(),
                    serial,
                },
            );
        }
        let bell = queue.bell.take();
        drop(queue);
        if let Some(bell) = bell {
            onetdns_core::poll::ring(bell);
        }
    }

    /// With the zone's current serial.
    pub(crate) fn enqueue_zone(&self, zone: &onetdns_authority::Zone) {
        self.enqueue(zone.origin(), zone.soa().serial);
    }

    #[cfg(test)]
    /// Queues for one target and sends nothing, so a test can read what was queued.
    pub(crate) fn queue_only() -> Self {
        Self {
            queue: Some(Arc::default()),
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
        let Some(queue) = &self.queue else {
            return Vec::new();
        };
        let mut queued: Vec<(String, u32)> = queue
            .lock_recover()
            .jobs
            .values()
            .map(|job| (job.origin.to_ascii_lower(), job.serial))
            .collect();
        queued.sort();
        queued
    }

    #[cfg(test)]
    /// Ends the worker's wait, so it sees its stop signal at once.
    fn wake(&self) {
        let bell = self
            .queue
            .as_ref()
            .and_then(|queue| queue.lock_recover().bell.take());
        if let Some(bell) = bell {
            onetdns_core::poll::ring(bell);
        }
    }
}

struct OutstandingNotify {
    origin: onetdns_proto::Name,
    serial: u32,
    id: u16,
    /// Resent as is.
    wire: Vec<u8>,
    /// The request's TSIG MAC, for checking the ack.
    request_mac: Option<Vec<u8>>,
    transmissions: u8,
    next_send: std::time::Instant,
}

/// Changes in quick succession go out as one notification.
const NOTIFY_COALESCE_DELAY: Duration = Duration::from_millis(20);

fn notify_wire(
    origin: &onetdns_proto::Name,
    id: u16,
    target: &NotifyRuntimeTarget,
) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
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
    let request_mac = target
        .tsig_key
        .as_ref()
        .map(|key| {
            onetdns_dnssec::tsig::sign_message(&mut message, key, onetdns_core::unix_now(), None)
                .map_err(|error| error.to_string())
        })
        .transpose()?;
    message
        .try_encode()
        .map(|wire| (wire, request_mac))
        .map_err(|error| error.to_string())
}

fn find_target(
    targets: &[NotifyRuntimeTarget],
    address: std::net::SocketAddr,
) -> Option<&NotifyRuntimeTarget> {
    targets.iter().find(|target| target.address == address)
}

fn outstanding_notify(
    origin: onetdns_proto::Name,
    serial: u32,
    target: &NotifyRuntimeTarget,
    delay: Duration,
) -> Result<OutstandingNotify, String> {
    let id = u16::from_ne_bytes(onetdns_core::random_array());
    let (wire, request_mac) = notify_wire(&origin, id, target)?;
    Ok(OutstandingNotify {
        origin,
        serial,
        id,
        wire,
        request_mac,
        transmissions: 0,
        next_send: std::time::Instant::now() + delay,
    })
}

/// Unchecked, any packet would count as an ack and stop the resends. None when `wire` does not
/// answer `outstanding`; an error when the target answered but the clocks disagree, which resending
/// cannot fix. Source and header ID come first, so a packet forged from a target's address costs
/// one verification, not one for each notification outstanding there.
fn notify_ack(
    wire: &[u8],
    source: std::net::SocketAddr,
    key: &NotifyJobKey,
    outstanding: &OutstandingNotify,
    targets: &[NotifyRuntimeTarget],
) -> Option<Result<(), onetdns_dnssec::tsig::TsigError>> {
    use onetdns_proto::{DnsClass, Message, RecordType};
    if source != key.target || wire.get(..2) != Some(&outstanding.id.to_be_bytes()[..]) {
        return None;
    }
    let target = find_target(targets, key.target)?;
    let message = if let Some(tsig_key) = &target.tsig_key {
        let request_mac = outstanding.request_mac.as_deref()?;
        match onetdns_dnssec::tsig::verify_wire(
            wire,
            tsig_key,
            onetdns_core::unix_now(),
            Some(request_mac),
        ) {
            Ok((stripped, _)) => Message::parse(&stripped).ok()?,
            Err(error @ onetdns_dnssec::tsig::TsigError::BadTime { .. }) => {
                return Some(Err(error));
            }
            Err(_) => return None,
        }
    } else {
        Message::parse(wire).ok()?
    };
    (message.header.response
        && message.header.authoritative
        && message.header.id == outstanding.id
        && message.header.opcode == 4
        && message.questions.len() == 1
        && message.questions[0]
            .name
            .eq_ignore_case(&outstanding.origin)
        && message.questions[0].qtype == RecordType::SOA
        && message.questions[0].qclass == DnsClass::IN)
        .then_some(Ok(()))
}

/// Index of an address family: IPv4 first.
fn family(address: std::net::SocketAddr) -> usize {
    usize::from(address.is_ipv6())
}

/// Notifications sent or about to be, until answered or given up. Answers and resends find theirs
/// through an index, not a scan: at startup every zone goes to every target at once.
#[derive(Default)]
struct InFlight {
    jobs: std::collections::HashMap<NotifyJobKey, OutstandingNotify>,
    /// Each job once, by when it is next due.
    due: std::collections::BTreeSet<(std::time::Instant, NotifyJobKey)>,
    /// By target and message ID, for matching answers.
    by_reply: std::collections::HashMap<(std::net::SocketAddr, u16), Vec<NotifyJobKey>>,
    /// Jobs per address family, for opening and closing the sockets.
    families: [usize; 2],
}

impl InFlight {
    /// Replaces any notification `key` had.
    fn insert(&mut self, key: NotifyJobKey, job: OutstandingNotify) {
        self.remove(&key);
        self.families[family(key.target)] += 1;
        self.due.insert((job.next_send, key.clone()));
        self.by_reply
            .entry((key.target, job.id))
            .or_default()
            .push(key.clone());
        self.jobs.insert(key, job);
    }

    fn remove(&mut self, key: &NotifyJobKey) -> Option<OutstandingNotify> {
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
        Some(job)
    }

    fn next_due(&self) -> Option<std::time::Instant> {
        self.due.first().map(|(at, _)| *at)
    }

    /// Hands each notification due by `now` to `send`, which returns when it is due again, or None
    /// to give it up.
    fn send_due(
        &mut self,
        now: std::time::Instant,
        mut send: impl FnMut(&NotifyJobKey, &mut OutstandingNotify) -> Option<std::time::Instant>,
    ) {
        let mut later = Vec::new();
        while self.due.first().is_some_and(|(at, _)| *at <= now) {
            let Some((_, key)) = self.due.pop_first() else {
                break;
            };
            let Some(job) = self.jobs.get_mut(&key) else {
                continue;
            };
            match send(&key, job) {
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

    /// The notification `wire` from `source` answers, and whether the answer holds.
    fn answered(
        &self,
        wire: &[u8],
        source: std::net::SocketAddr,
        targets: &[NotifyRuntimeTarget],
    ) -> Option<(NotifyJobKey, Result<(), onetdns_dnssec::tsig::TsigError>)> {
        let id = u16::from_be_bytes([*wire.first()?, *wire.get(1)?]);
        self.by_reply.get(&(source, id))?.iter().find_map(|key| {
            let outstanding = self.jobs.get(key)?;
            notify_ack(wire, source, key, outstanding, targets).map(|ack| (key.clone(), ack))
        })
    }
}

/// Reads at most one datagram for each notification in flight, the most one round can use, so a
/// flood of them cannot keep the worker from sending.
fn receive_notify_acks(
    socket: &std::net::UdpSocket,
    in_flight: &mut InFlight,
    targets: &[NotifyRuntimeTarget],
) {
    let mut wire = [0u8; 65_535];
    for _ in 0..in_flight.jobs.len() {
        let (length, source) = match socket.recv_from(&mut wire) {
            Ok(received) => received,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => {
                onetdns_core::warn!(event = "authority.notify_receive_failed", %error, "No ACK received for DNS NOTIFY");
                break;
            }
        };
        let Some((job_key, ack)) = in_flight.answered(&wire[..length], source, targets) else {
            continue;
        };
        if let Some(done) = in_flight.remove(&job_key) {
            let target = job_key.target;
            match ack {
                Ok(()) => {
                    onetdns_core::info!(event = "authority.notify_acknowledged", zone = %done.origin.to_ascii_lower(), serial = done.serial, %target, transmissions = done.transmissions, "DNS NOTIFY acknowledged");
                }
                Err(error) => {
                    onetdns_core::warn!(event = "authority.notify_tsig_time_failed", zone = %done.origin.to_ascii_lower(), serial = done.serial, %target, %error, "DNS NOTIFY failed the TSIG time check; not resending");
                }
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

    fn for_target(&self, address: std::net::SocketAddr) -> Option<&std::net::UdpSocket> {
        self.0[family(address)].as_ref()
    }

    /// Opens the families `in_flight` needs and closes the rest.
    fn fit(&mut self, in_flight: &InFlight) {
        for (index, slot) in self.0.iter_mut().enumerate() {
            if in_flight.families[index] == 0 {
                *slot = None;
                continue;
            }
            if slot.is_some() {
                continue;
            }
            let bound = if index == 0 {
                onetdns_core::udp::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
            } else {
                onetdns_core::udp::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))
            };
            match bound.and_then(|socket| socket.set_nonblocking(true).map(|()| socket)) {
                Ok(socket) => *slot = Some(socket),
                Err(error) => {
                    let family = if index == 0 { "IPv4" } else { "IPv6" };
                    onetdns_core::warn!(event = "authority.notify_socket_failed", family, %error, "Could not open a socket for DNS NOTIFY; notifications to this address family time out");
                }
            }
        }
    }
}

/// Doubles with each transmission.
fn retry_delay(policy: NotifyRetryPolicy, transmissions: u8) -> Duration {
    let shift = u32::from(transmissions.saturating_sub(1).min(20));
    policy
        .initial
        .checked_mul(1u32 << shift)
        .unwrap_or(Duration::MAX)
}

/// Collects answers that already arrived before choosing what to resend, so a worker that wakes
/// late, past a resend time, does not resend a notification already answered. A target a reload
/// removed is dropped when its notification next comes due.
fn notify_round(
    in_flight: &mut InFlight,
    sockets: &mut NotifySockets,
    jobs: std::collections::HashMap<NotifyJobKey, NotifyJob>,
    targets: &[NotifyRuntimeTarget],
    policy: NotifyRetryPolicy,
) {
    for socket in sockets.open() {
        receive_notify_acks(socket, in_flight, targets);
    }
    for (job_key, job) in jobs {
        let Some(target) = find_target(targets, job_key.target) else {
            continue;
        };
        if let Some(outstanding) = in_flight.jobs.get_mut(&job_key) {
            if outstanding.transmissions == 0 {
                outstanding.serial = job.serial;
                continue;
            }
        }
        match outstanding_notify(job.origin, job.serial, target, NOTIFY_COALESCE_DELAY) {
            Ok(outstanding) => in_flight.insert(job_key, outstanding),
            Err(error) => {
                onetdns_core::error!(event = "authority.notify_encode_failed", serial = job.serial, %error, "Could not encode DNS NOTIFY")
            }
        }
    }

    let now = std::time::Instant::now();
    in_flight.send_due(now, |job_key, outstanding| {
        find_target(targets, job_key.target)?;
        let address = job_key.target;
        let socket = sockets
            .for_target(address)
            .filter(|_| outstanding.transmissions <= policy.retransmissions);
        let Some(socket) = socket else {
            onetdns_core::warn!(event = "authority.notify_timeout", zone = %outstanding.origin.to_ascii_lower(), serial = outstanding.serial, target = %address, transmissions = outstanding.transmissions, "DNS NOTIFY expired without an ACK");
            return None;
        };
        Some(match socket.send_to(&outstanding.wire, address) {
            Ok(length) if length == outstanding.wire.len() => {
                outstanding.transmissions += 1;
                onetdns_core::info!(event = "authority.notify_sent", zone = %outstanding.origin.to_ascii_lower(), serial = outstanding.serial, target = %address, transmission = outstanding.transmissions, "Sent DNS NOTIFY");
                now + retry_delay(policy, outstanding.transmissions)
            }
            Ok(_) => now + Duration::from_millis(10),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                now + Duration::from_millis(10)
            }
            Err(error) => {
                outstanding.transmissions += 1;
                onetdns_core::warn!(event = "authority.notify_send_failed", zone = %outstanding.origin.to_ascii_lower(), target = %address, transmission = outstanding.transmissions, %error, "Failed to send DNS NOTIFY");
                now + retry_delay(policy, outstanding.transmissions)
            }
        })
    });
    sockets.fit(in_flight);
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
        queue: Some(queue.clone()),
        targets: targets.clone(),
    };
    let thread = std::thread::Builder::new()
        .name("dns-notify".into())
        .spawn(move || {
            let mut in_flight = InFlight::default();
            let mut sockets = NotifySockets::default();
            let mut waiting = onetdns_core::poll::PollSet::default();
            let mut wait_failures = 0u64;
            while !shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                let jobs = {
                    let mut queue = queue.lock_recover();
                    queue.bell = Some(bell.addr());
                    std::mem::take(&mut queue.jobs)
                };
                notify_round(&mut in_flight, &mut sockets, jobs, &targets.load(), policy);
                // Nothing rings on shutdown, so no wait outlasts the stop signal's poll interval.
                let timeout = in_flight.next_due().map_or(SHUTDOWN_POLL, |due| {
                    due.saturating_duration_since(std::time::Instant::now())
                        .min(SHUTDOWN_POLL)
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
                        std::thread::sleep(timeout);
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
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use onetdns_core::MutexExt;

    #[test]
    fn notify_dispatcher_retries_until_a_matching_ack_arrives() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // Read timeout for the notification and its resends; shorter than the resend interval, the
        // read would end before a resend arrives.
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let target = NotifyRuntimeTarget {
            address: receiver.local_addr().unwrap(),
            tsig_key: None,
        };
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, worker) = spawn_notify_worker(
            vec![target],
            NotifyRetryPolicy {
                initial: Duration::from_millis(300),
                retransmissions: 3,
            },
            shutdown.clone(),
        )
        .unwrap();
        let origin = onetdns_proto::Name::from_str("notify.test").unwrap();
        sender.enqueue(&origin, 7);

        let mut wire = [0u8; 2048];
        let (first_len, source) = receiver.recv_from(&mut wire).unwrap();
        let first = onetdns_proto::Message::parse(&wire[..first_len]).unwrap();
        assert_eq!(first.header.opcode, 4);
        assert!(!first.header.response);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while sender.queue.as_ref().unwrap().lock_recover().bell.is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "작업이 다음 일을 받을 때 깨울 종을 남기지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let mut wrong = onetdns_proto::Message::default();
        wrong.header.id = first.header.id.wrapping_add(1);
        wrong.header.response = true;
        wrong.header.opcode = 4;
        wrong.header.authoritative = true;
        wrong.questions = first.questions.clone();
        receiver
            .send_to(&wrong.try_encode().unwrap(), source)
            .unwrap();

        let (retry_len, retry_source) = receiver.recv_from(&mut wire).unwrap();
        let retry = onetdns_proto::Message::parse(&wire[..retry_len]).unwrap();
        assert_eq!(retry.header.id, first.header.id, "동일 transaction 재전송");
        let mut ack = onetdns_proto::Message::default();
        ack.header.id = retry.header.id;
        ack.header.response = true;
        ack.header.opcode = 4;
        ack.header.authoritative = true;
        ack.questions = retry.questions;
        receiver
            .send_to(&ack.try_encode().unwrap(), retry_source)
            .unwrap();

        // The interval doubles, so the next resend comes 600 ms after the first. The silence window
        // must be longer to show the resends really stopped, which also gives the sender that much
        // time to handle the ACK.
        receiver
            .set_read_timeout(Some(Duration::from_millis(900)))
            .unwrap();
        assert!(
            receiver.recv_from(&mut wire).is_err(),
            "일치하는 ACK 뒤에는 재전송을 중단해야 함"
        );
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.wake();
        worker.join().unwrap();
    }

    #[test]
    fn notify_dispatcher_requires_a_valid_tsig_ack_when_configured() {
        use onetdns_dnssec::tsig::{self, WireVerification};

        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // Read timeout for the notification and its resends; shorter than the resend interval, the
        // read would end before a resend arrives.
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let key = tsig::TsigKey::new(
            onetdns_proto::Name::from_str("notify-key.test").unwrap(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, worker) = spawn_notify_worker(
            vec![NotifyRuntimeTarget {
                address: receiver.local_addr().unwrap(),
                tsig_key: Some(Arc::new(key.clone())),
            }],
            NotifyRetryPolicy {
                initial: Duration::from_millis(300),
                retransmissions: 2,
            },
            shutdown.clone(),
        )
        .unwrap();
        let origin = onetdns_proto::Name::from_str("signed-notify.test").unwrap();
        sender.enqueue(&origin, 9);

        let mut wire = [0u8; 2048];
        let (first_len, source) = receiver.recv_from(&mut wire).unwrap();
        let (stripped, verified) = match tsig::verify_wire_detailed(
            &wire[..first_len],
            &key,
            onetdns_core::unix_now(),
            None,
        )
        .unwrap()
        {
            WireVerification::Valid { stripped, tsig } => (stripped, tsig),
            WireVerification::BadTime { .. } => panic!("fresh NOTIFY TSIG"),
        };
        let request = onetdns_proto::Message::parse(&stripped).unwrap();

        let mut unsigned_ack = onetdns_proto::Message::default();
        unsigned_ack.header.id = request.header.id;
        unsigned_ack.header.response = true;
        unsigned_ack.header.opcode = 4;
        unsigned_ack.header.authoritative = true;
        unsigned_ack.questions = request.questions.clone();
        receiver
            .send_to(&unsigned_ack.try_encode().unwrap(), source)
            .unwrap();

        let (retry_len, retry_source) = receiver.recv_from(&mut wire).unwrap();
        let retry_verified = match tsig::verify_wire_detailed(
            &wire[..retry_len],
            &key,
            onetdns_core::unix_now(),
            None,
        )
        .unwrap()
        {
            WireVerification::Valid { tsig, .. } => tsig,
            WireVerification::BadTime { .. } => panic!("fresh retry TSIG"),
        };
        let mut signed_ack = unsigned_ack;
        tsig::sign_response_message(
            &mut signed_ack,
            &key,
            onetdns_core::unix_now(),
            &retry_verified,
        )
        .unwrap();
        receiver
            .send_to(&signed_ack.try_encode().unwrap(), retry_source)
            .unwrap();

        // Longer than the next resend, as in the test above.
        receiver
            .set_read_timeout(Some(Duration::from_millis(900)))
            .unwrap();
        assert!(receiver.recv_from(&mut wire).is_err());
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.wake();
        worker.join().unwrap();
        assert_eq!(verified.mac().len(), 32);
    }

    /// The target refused our time; resending cannot change that until a clock is fixed.
    #[test]
    fn a_signed_badtime_refusal_ends_the_notification() {
        use onetdns_dnssec::tsig::{self, WireVerification};

        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let key = tsig::TsigKey::new(
            onetdns_proto::Name::from_str("clock-notify.test").unwrap(),
            vec![5; 32],
        )
        .unwrap();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, worker) = spawn_notify_worker(
            vec![NotifyRuntimeTarget {
                address: receiver.local_addr().unwrap(),
                tsig_key: Some(Arc::new(key.clone())),
            }],
            NotifyRetryPolicy {
                initial: Duration::from_millis(300),
                retransmissions: 2,
            },
            shutdown.clone(),
        )
        .unwrap();
        sender.enqueue(
            &onetdns_proto::Name::from_str("clock-notify.test").unwrap(),
            3,
        );

        let mut wire = [0u8; 2048];
        let (length, source) = receiver.recv_from(&mut wire).unwrap();
        // The target's clock runs 400 seconds behind ours.
        let target_now = onetdns_core::unix_now() - 400;
        let WireVerification::BadTime {
            stripped,
            tsig: request,
        } = tsig::verify_wire_detailed(&wire[..length], &key, target_now, None).unwrap()
        else {
            panic!("대상의 시계로는 NOTIFY 시각이 창 밖입니다");
        };
        let notify = onetdns_proto::Message::parse(&stripped).unwrap();
        let mut refusal = onetdns_proto::Message::default();
        refusal.header.id = notify.header.id;
        refusal.header.response = true;
        refusal.header.opcode = 4;
        refusal.header.rcode = 9;
        refusal.questions = notify.questions;
        tsig::sign_badtime_response(&mut refusal, &key, &request, target_now).unwrap();
        receiver
            .send_to(&refusal.try_encode().unwrap(), source)
            .unwrap();

        // Longer than the next resend, as in the tests above.
        receiver
            .set_read_timeout(Some(Duration::from_millis(900)))
            .unwrap();
        assert!(
            receiver.recv_from(&mut wire).is_err(),
            "시각을 거절한 대상에게는 다시 보내지 않습니다"
        );
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.wake();
        worker.join().unwrap();
    }

    #[test]
    fn an_ack_is_matched_by_its_header_id_before_its_signature() {
        use onetdns_dnssec::tsig::{self, WireVerification};

        let key = tsig::TsigKey::new(
            onetdns_proto::Name::from_str("ack-id.test").unwrap(),
            vec![3; 32],
        )
        .unwrap();
        let targets = [NotifyRuntimeTarget {
            address: "127.0.0.1:5300".parse().unwrap(),
            tsig_key: Some(Arc::new(key.clone())),
        }];
        let origin = onetdns_proto::Name::from_str("ack-id.test").unwrap();
        let outstanding =
            outstanding_notify(origin.clone(), 1, &targets[0], Duration::ZERO).unwrap();
        let job_key = NotifyJobKey {
            origin: origin.canonical_key(),
            target: targets[0].address,
        };
        let WireVerification::Valid {
            stripped,
            tsig: request,
        } = tsig::verify_wire_detailed(&outstanding.wire, &key, onetdns_core::unix_now(), None)
            .unwrap()
        else {
            panic!("방금 서명한 NOTIFY 입니다");
        };
        let mut ack = onetdns_proto::Message::parse(&stripped).unwrap();
        ack.header.response = true;
        tsig::sign_response_message(&mut ack, &key, onetdns_core::unix_now(), &request).unwrap();
        let mut wire = ack.try_encode().unwrap();
        let answer =
            |wire: &[u8]| notify_ack(wire, targets[0].address, &job_key, &outstanding, &targets);
        assert_eq!(answer(&wire), Some(Ok(())));
        // The signature still carries the notification's ID; only the header differs.
        wire[..2].copy_from_slice(&outstanding.id.wrapping_add(1).to_be_bytes());
        assert_eq!(
            answer(&wire),
            None,
            "헤더 ID 가 다른 응답은 서명을 확인하기 전에 버립니다"
        );
    }

    #[test]
    fn a_target_removed_while_its_notification_is_outstanding_is_dropped() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let removed = NotifyRuntimeTarget {
            address: receiver.local_addr().unwrap(),
            tsig_key: None,
        };
        let origin = onetdns_proto::Name::from_str("removed.test").unwrap();
        let outstanding = outstanding_notify(origin.clone(), 1, &removed, Duration::ZERO).unwrap();
        let key = NotifyJobKey {
            origin: origin.canonical_key(),
            target: removed.address,
        };
        let mut in_flight = InFlight::default();
        in_flight.insert(key, outstanding);
        notify_round(
            &mut in_flight,
            &mut NotifySockets([Some(socket), None]),
            std::collections::HashMap::new(),
            &[],
            NotifyRetryPolicy::default(),
        );
        assert!(
            in_flight.jobs.is_empty(),
            "목록에서 빠진 대상의 알림이 남았습니다"
        );
        receiver
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut wire = [0u8; 512];
        assert!(
            receiver.recv_from(&mut wire).is_err(),
            "목록에서 빠진 대상에 알림을 보냈습니다"
        );
    }

    #[test]
    /// A worker that wakes late sees the resend time and the ack in the same round; choosing
    /// resends before collecting acks would send the same notification to a target that already
    /// answered.
    fn notify_round_collects_arrived_acks_before_retransmitting() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let targets = vec![NotifyRuntimeTarget {
            address: receiver.local_addr().unwrap(),
            tsig_key: None,
        }];
        let origin = onetdns_proto::Name::from_str("late-ack.test").unwrap();
        let mut outstanding =
            outstanding_notify(origin.clone(), 3, &targets[0], Duration::ZERO).unwrap();
        outstanding.transmissions = 1;

        let mut ack = onetdns_proto::Message::parse(&outstanding.wire).unwrap();
        ack.header.response = true;
        receiver
            .send_to(&ack.try_encode().unwrap(), socket.local_addr().unwrap())
            .unwrap();
        let mut wire = [0u8; 2048];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while socket.peek_from(&mut wire).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "답이 알림 소켓에 닿지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let key = NotifyJobKey {
            origin: origin.canonical_key(),
            target: targets[0].address,
        };
        let mut in_flight = InFlight::default();
        in_flight.insert(key, outstanding);
        notify_round(
            &mut in_flight,
            &mut NotifySockets([Some(socket), None]),
            std::collections::HashMap::new(),
            &targets,
            NotifyRetryPolicy::default(),
        );
        assert!(in_flight.jobs.is_empty(), "도착한 답을 거두지 않았습니다");
        receiver
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(
            receiver.recv_from(&mut wire).is_err(),
            "답을 받은 알림을 다시 보냈습니다"
        );
    }

    #[test]
    fn notify_pending_work_is_coalesced_per_zone_and_target() {
        let queue = Arc::new(Mutex::new(NotifyQueue::default()));
        let sender = NotifySender {
            queue: Some(queue.clone()),
            targets: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![
                NotifyRuntimeTarget {
                    address: "127.0.0.1:5353".parse().unwrap(),
                    tsig_key: None,
                },
            ]))),
        };
        let origin = onetdns_proto::Name::from_str("coalesce.test").unwrap();
        for serial in 1..=10_000 {
            sender.enqueue(&origin, serial);
        }
        let queue = queue.lock_recover();
        assert_eq!(
            queue.jobs.len(),
            1,
            "중복 변경 폭주가 큐 메모리를 늘리면 안 됨"
        );
        assert_eq!(queue.jobs.values().next().unwrap().serial, 10_000);
    }

    /// The worker sleeps until a ring; a job queued without one waits out the whole sleep.
    #[test]
    fn a_queued_job_rings_the_waiting_worker_once_and_no_target_rings_nothing() {
        let bell = onetdns_core::poll::Bell::new().unwrap();
        let queue = Arc::new(Mutex::new(NotifyQueue {
            bell: Some(bell.addr()),
            ..NotifyQueue::default()
        }));
        let targets = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(Vec::new())));
        let sender = NotifySender {
            queue: Some(queue.clone()),
            targets: targets.clone(),
        };
        let origin = onetdns_proto::Name::from_str("ring.test").unwrap();
        sender.enqueue(&origin, 1);
        assert!(
            !onetdns_core::poll::readable(bell.socket(), Duration::from_millis(100)).unwrap(),
            "대상이 없는데 작업을 깨웠습니다"
        );
        assert!(queue.lock_recover().bell.is_some());
        assert!(sender.queued().is_empty(), "대상이 없는데 큐에 넣었습니다");

        targets.store(Arc::new(vec![NotifyRuntimeTarget {
            address: "192.0.2.1:53".parse().unwrap(),
            tsig_key: None,
        }]));
        sender.enqueue(&origin, 2);
        sender.enqueue(&origin, 3);
        assert!(
            onetdns_core::poll::readable(bell.socket(), Duration::from_secs(5)).unwrap(),
            "기다리는 작업을 깨우지 않았습니다"
        );
        let mut rings = 0;
        let mut buf = [0u8; 8];
        while bell.socket().recv_from(&mut buf).is_ok() {
            rings += 1;
        }
        assert_eq!(rings, 1, "한 번 깨운 작업을 다시 깨웠습니다");
        assert_eq!(sender.queued(), [("ring.test".to_owned(), 3)]);
    }

    /// Every job sits once in each index, so removing it leaves nothing behind.
    #[test]
    fn in_flight_keeps_its_indexes_in_step_with_its_jobs() {
        let v4 = NotifyRuntimeTarget {
            address: "192.0.2.1:53".parse().unwrap(),
            tsig_key: None,
        };
        let v6 = NotifyRuntimeTarget {
            address: "[2001:db8::1]:53".parse().unwrap(),
            tsig_key: None,
        };
        let origin = onetdns_proto::Name::from_str("index.test").unwrap();
        let key = |target: &NotifyRuntimeTarget| NotifyJobKey {
            origin: origin.canonical_key(),
            target: target.address,
        };
        let job = |target, delay| outstanding_notify(origin.clone(), 1, target, delay).unwrap();
        let mut in_flight = InFlight::default();
        in_flight.insert(key(&v4), job(&v4, Duration::ZERO));
        in_flight.insert(key(&v6), job(&v6, Duration::from_secs(60)));
        in_flight.insert(key(&v4), job(&v4, Duration::ZERO));
        let entries = |in_flight: &InFlight| {
            (
                in_flight.due.len(),
                in_flight.by_reply.values().map(Vec::len).sum::<usize>(),
                in_flight.families,
            )
        };
        assert_eq!(
            entries(&in_flight),
            (2, 2, [1, 1]),
            "교체한 알림이 남았습니다"
        );

        let now = std::time::Instant::now();
        let mut handed = Vec::new();
        in_flight.send_due(now, |key, _| {
            handed.push(key.target);
            Some(now + Duration::from_secs(1))
        });
        assert_eq!(handed, [v4.address], "때가 되지 않은 알림을 넘겼습니다");
        assert_eq!(in_flight.next_due(), Some(now + Duration::from_secs(1)));

        assert!(in_flight.remove(&key(&v4)).is_some());
        assert_eq!(
            entries(&in_flight),
            (1, 1, [0, 1]),
            "다시 잡은 일정이 남았습니다"
        );
        in_flight.send_due(now + Duration::from_secs(120), |_, _| None);
        assert!(in_flight.jobs.is_empty());
        assert_eq!(
            entries(&in_flight),
            (0, 0, [0, 0]),
            "포기한 알림이 남았습니다"
        );
    }

    /// Message IDs are random per notification, so two in flight to one target can share one.
    #[test]
    fn an_answer_finds_its_notification_among_those_sharing_its_id() {
        let target = NotifyRuntimeTarget {
            address: "192.0.2.1:53".parse().unwrap(),
            tsig_key: None,
        };
        let mut in_flight = InFlight::default();
        for zone in ["a.test", "b.test"] {
            let origin = onetdns_proto::Name::from_str(zone).unwrap();
            let mut job = outstanding_notify(origin.clone(), 1, &target, Duration::ZERO).unwrap();
            job.id = 7;
            job.wire = notify_wire(&origin, 7, &target).unwrap().0;
            let key = NotifyJobKey {
                origin: origin.canonical_key(),
                target: target.address,
            };
            in_flight.insert(key, job);
        }
        let mut ack = onetdns_proto::Message::parse(
            &notify_wire(
                &onetdns_proto::Name::from_str("b.test").unwrap(),
                7,
                &target,
            )
            .unwrap()
            .0,
        )
        .unwrap();
        ack.header.response = true;
        let wire = ack.try_encode().unwrap();
        let targets = [target.clone()];
        let (key, verdict) = in_flight
            .answered(&wire, target.address, &targets)
            .expect("같은 ID 를 쓰는 알림 가운데 답의 영역을 찾지 못했습니다");
        assert_eq!(
            key.origin,
            onetdns_proto::Name::from_str("b.test")
                .unwrap()
                .canonical_key()
        );
        assert!(verdict.is_ok());
        assert!(
            in_flight
                .answered(&wire, "192.0.2.2:53".parse().unwrap(), &targets)
                .is_none(),
            "다른 주소에서 온 답을 받았습니다"
        );
    }

    #[test]
    fn notify_sockets_are_open_only_for_families_in_flight() {
        let target = NotifyRuntimeTarget {
            address: "127.0.0.1:53".parse().unwrap(),
            tsig_key: None,
        };
        let origin = onetdns_proto::Name::from_str("socket.test").unwrap();
        let key = NotifyJobKey {
            origin: origin.canonical_key(),
            target: target.address,
        };
        let mut in_flight = InFlight::default();
        let mut sockets = NotifySockets::default();
        sockets.fit(&in_flight);
        assert_eq!(
            sockets.open().count(),
            0,
            "알릴 것이 없는데 소켓을 열었습니다"
        );

        in_flight.insert(
            key.clone(),
            outstanding_notify(origin, 1, &target, Duration::ZERO).unwrap(),
        );
        sockets.fit(&in_flight);
        assert!(sockets.for_target(target.address).is_some());
        assert_eq!(
            sockets.open().count(),
            1,
            "알림이 없는 주소 체계의 소켓을 열었습니다"
        );

        in_flight.remove(&key);
        sockets.fit(&in_flight);
        assert_eq!(
            sockets.open().count(),
            0,
            "알림이 끝났는데 소켓을 닫지 않았습니다"
        );
    }

    #[test]
    fn notify_dispatcher_uses_an_ipv6_socket_for_ipv6_targets() {
        let Ok(receiver) = std::net::UdpSocket::bind("[::1]:0") else {
            return;
        };
        // With zero retransmissions, a missed first notification never comes again, so the timeout
        // is generous for slow machines.
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, worker) = spawn_notify_worker(
            vec![NotifyRuntimeTarget {
                address: receiver.local_addr().unwrap(),
                tsig_key: None,
            }],
            NotifyRetryPolicy {
                initial: Duration::from_millis(100),
                retransmissions: 0,
            },
            shutdown.clone(),
        )
        .unwrap();
        sender.enqueue(&onetdns_proto::Name::from_str("notify-v6.test").unwrap(), 1);
        let mut wire = [0u8; 2048];
        let (length, _) = receiver.recv_from(&mut wire).unwrap();
        let request = onetdns_proto::Message::parse(&wire[..length]).unwrap();
        assert_eq!(request.questions[0].name.to_ascii_lower(), "notify-v6.test");
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.wake();
        worker.join().unwrap();
    }
}
