//! SOA serial queries for many zones over one UDP socket per address family, paced and resent per
//! primary.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_authority::budget;
use onetdns_core::memory::{map_entry_bytes, queue_room, tree_bytes, Share};
use onetdns_core::{shrink_if_sparse, unix_now};
use onetdns_dnssec::tsig::TsigKey;

use super::{SecondaryRefreshJob, XferEntry};
use crate::zones::tsig::TsigKeys;
use crate::zones::window::{Window, INITIAL_TIMEOUT};

#[derive(Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct SecondarySoaProbeKey {
    /// The response is matched by this socket and the query ID.
    source: SocketAddr,
    id: u16,
}

struct PendingSecondarySoa {
    job: SecondaryRefreshJob,
    tsig_key: Option<Arc<TsigKey>>,
    request_mac: Option<Vec<u8>>,
    /// Resent as is, so the answer to any copy is its answer.
    wire: Vec<u8>,
    /// When it last went out.
    sent: Instant,
    /// Resent: it no longer holds a place in its primary's window, and its answer, which could be
    /// to any copy, does not time the round trip (Karn's rule).
    resent: bool,
    /// When it is next resent, or fails once that is its deadline.
    due: Instant,
    deadline: Instant,
}

impl PendingSecondarySoa {
    fn bytes(&self) -> usize {
        let (_, due) = tree_bytes::<(Instant, SecondarySoaProbeKey), ()>();
        map_entry_bytes::<(SecondarySoaProbeKey, Self)>()
            + due
            + self.wire.capacity()
            + self.request_mac.as_ref().map_or(0, Vec::capacity)
    }
}

pub(super) struct SecondarySoaProbeResult {
    pub(super) job: SecondaryRefreshJob,
    /// The primary's serial; None when the answer was cut short, and the transfer must tell.
    pub(super) result: Result<Option<u32>, String>,
}

/// One primary's window and the zones waiting their turn.
#[derive(Default)]
struct Primary {
    window: Window,
    /// NOTIFY'd zones and zones not held go before `background`; each in the order they came due.
    priority: VecDeque<SecondaryRefreshJob>,
    background: VecDeque<SecondaryRefreshJob>,
}

impl Primary {
    fn next(&mut self) -> Option<SecondaryRefreshJob> {
        let line = if self.priority.is_empty() {
            &mut self.background
        } else {
            &mut self.priority
        };
        let job = line.pop_front();
        trim(line);
        job
    }
}

fn trim(line: &mut VecDeque<SecondaryRefreshJob>) {
    if let Some(room) = queue_room(line.len(), line.capacity()) {
        line.shrink_to(room);
    }
}

/// The queries out, by key and by when each is next due, and the primaries they and the waiting
/// zones go to, so a round works only on the queries it answers, resends, fails or sends.
struct Queries {
    pending: HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
    /// Each query out once, by when it is next resent or fails.
    due: BTreeSet<(Instant, SecondarySoaProbeKey)>,
    primaries: HashMap<SocketAddr, Primary>,
    /// Primaries given a zone or a free place since they last sent: the only ones that can send.
    touched: HashSet<SocketAddr>,
    share: Share,
}

impl Queries {
    /// Takes the query out of flight, answered at `answered` or given up.
    fn land(
        &mut self,
        key: &SecondarySoaProbeKey,
        answered: Option<Instant>,
    ) -> Option<PendingSecondarySoa> {
        let probe = self.pending.remove(key)?;
        shrink_if_sparse(&mut self.pending);
        self.due.remove(&(probe.due, *key));
        self.share.resize(probe.bytes(), 0);
        if !probe.resent {
            if let Some(primary) = self.primaries.get_mut(&key.source) {
                primary
                    .window
                    .landed(answered.map(|at| at.saturating_duration_since(probe.sent)));
            }
            self.touched.insert(key.source);
        }
        Some(probe)
    }
}

/// Asks the serials of many zones over a few sockets; a socket per zone would run out of handles
/// with many zones.
pub(super) struct SecondarySoaProber {
    ipv4: Option<UdpSocket>,
    ipv6: Option<UdpSocket>,
    timeout: Duration,
    queries: Queries,
}

impl SecondarySoaProber {
    pub(super) fn new(entries: &[XferEntry], timeout: Duration) -> std::io::Result<Self> {
        let ipv4 = if entries.iter().any(|entry| entry.primary.is_ipv4()) {
            let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?;
            socket.set_nonblocking(true)?;
            Some(socket)
        } else {
            None
        };
        let ipv6 = if entries.iter().any(|entry| entry.primary.is_ipv6()) {
            let socket = onetdns_core::udp::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))?;
            socket.set_nonblocking(true)?;
            Some(socket)
        } else {
            None
        };
        Ok(Self {
            ipv4,
            ipv6,
            timeout,
            queries: Queries {
                pending: HashMap::new(),
                due: BTreeSet::new(),
                primaries: HashMap::new(),
                touched: HashSet::new(),
                share: budget::share(),
            },
        })
    }

    /// The sockets answers come in on; none while no query is out, when a late answer would keep
    /// them ready with nothing to read it for.
    pub(super) fn sockets(&self) -> impl Iterator<Item = &UdpSocket> {
        let asking = !self.queries.pending.is_empty();
        [&self.ipv4, &self.ipv6]
            .into_iter()
            .flatten()
            .filter(move |_| asking)
    }

    /// When the prober has work no answer brings: at once when a primary got room or a zone since
    /// the last `poll`, else when the next query out is resent or fails.
    pub(super) fn wake_at(&self) -> Option<Instant> {
        if !self.queries.touched.is_empty() {
            return Some(Instant::now());
        }
        self.queries.due.first().map(|&(due, _)| due)
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&SecondaryRefreshJob) -> bool) {
        let dropped: Vec<SecondarySoaProbeKey> = self
            .queries
            .pending
            .iter()
            .filter(|(_, probe)| !keep(&probe.job))
            .map(|(&key, _)| key)
            .collect();
        for key in dropped {
            self.queries.land(&key, None);
        }
        for primary in self.queries.primaries.values_mut() {
            for line in [&mut primary.priority, &mut primary.background] {
                line.retain(&mut keep);
                trim(line);
            }
        }
    }

    /// Puts the zone in line at its primary; `poll` sends the query once the primary has room.
    pub(super) fn start(&mut self, job: SecondaryRefreshJob) {
        let address = job.entry.primary_addr();
        let primary = self.queries.primaries.entry(address).or_default();
        if job.priority {
            primary.priority.push_back(job);
        } else {
            primary.background.push_back(job);
        }
        self.queries.touched.insert(address);
    }

    /// Reads at most one datagram for each query out, the most one round can use, so a flood of
    /// them cannot keep the task from its other work.
    fn receive_socket(
        socket: &UdpSocket,
        now: Instant,
        queries: &mut Queries,
        completed: &mut Vec<SecondarySoaProbeResult>,
    ) {
        let mut wire = [0u8; 65_535];
        for _ in 0..queries.pending.len() {
            let (length, source) = match socket.recv_from(&mut wire) {
                Ok(received) => received,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    onetdns_core::warn!(event = "authority.secondary_soa_receive_failed", %error, "Failed to read from the secondary SOA response socket");
                    break;
                }
            };
            if length < 2 {
                continue;
            }
            let id = u16::from_be_bytes([wire[0], wire[1]]);
            let key = SecondarySoaProbeKey { source, id };
            let Some(probe) = queries.pending.get(&key) else {
                continue;
            };
            let origin = &probe.job.entry.name;
            let result = match probe.tsig_key.as_deref() {
                Some(tsig_key) => match onetdns_dnssec::tsig::verify_wire(
                    &wire[..length],
                    tsig_key,
                    unix_now(),
                    probe.request_mac.as_deref(),
                ) {
                    Ok((stripped, _)) => soa_answer(&stripped, key.id, origin),
                    // The MAC matched, so the primary answered; asking again cannot help until a
                    // clock is fixed.
                    Err(error @ onetdns_dnssec::tsig::TsigError::BadTime { .. }) => {
                        Some(Err(format!("TSIG time check failed: {error}")))
                    }
                    Err(_) => None,
                },
                None => soa_answer(&wire[..length], key.id, origin),
            };
            let Some(result) = result else { continue };
            if let Some(probe) = queries.land(&key, Some(now)) {
                completed.push(SecondarySoaProbeResult {
                    job: probe.job,
                    result,
                });
            }
        }
    }

    /// Resends each query whose answer did not come within its primary's timeout, and fails those
    /// at their deadline or that cannot be resent, as a first send that cannot go out fails. A query
    /// first due unanswered gives up its place in the window and shrinks it, whether it goes again
    /// or fails: it is likely lost, and holding the place would hold back the zones behind it.
    fn resend_due(&mut self, now: Instant, completed: &mut Vec<SecondarySoaProbeResult>) {
        let mut later = Vec::new();
        while self.queries.due.first().is_some_and(|&(due, _)| due <= now) {
            let Some((_, key)) = self.queries.due.pop_first() else {
                break;
            };
            let Some(probe) = self.queries.pending.get_mut(&key) else {
                continue;
            };
            let window = &mut self.queries.primaries.entry(key.source).or_default().window;
            window.expired(now.saturating_duration_since(probe.sent), INITIAL_TIMEOUT);
            if !probe.resent {
                probe.resent = true;
                window.lost(probe.sent, now);
                self.queries.touched.insert(key.source);
            }
            let socket = if key.source.is_ipv4() {
                self.ipv4.as_ref()
            } else {
                self.ipv6.as_ref()
            };
            let resent = if now < probe.deadline {
                transmit(socket, &probe.wire, key.source)
            } else {
                Err("SOA query timed out".to_string())
            };
            if let Err(error) = resent {
                if let Some(probe) = self.queries.land(&key, None) {
                    completed.push(SecondarySoaProbeResult {
                        job: probe.job,
                        result: Err(error),
                    });
                }
                continue;
            }
            probe.sent = now;
            probe.due = (now + window.timeout(INITIAL_TIMEOUT)).min(probe.deadline);
            later.push((probe.due, key));
        }
        // Put back after the loop, so a query due again by `now` waits for the next round.
        self.queries.due.extend(later);
    }

    /// Collects answers, resends or fails the queries due, then sends waiting queries while their
    /// primaries have room: a window that asks every zone `zones_at` says a primary serves within
    /// one timeout.
    pub(super) fn poll(
        &mut self,
        tsig_keys: &TsigKeys,
        zones_at: impl Fn(SocketAddr) -> usize,
    ) -> Vec<SecondarySoaProbeResult> {
        let mut completed = Vec::new();
        let now = Instant::now();
        for socket in [&self.ipv4, &self.ipv6].into_iter().flatten() {
            Self::receive_socket(socket, now, &mut self.queries, &mut completed);
        }
        self.resend_due(now, &mut completed);
        // Taken out and put back empty, so the set keeps its room across rounds.
        let mut touched = std::mem::take(&mut self.queries.touched);
        for address in touched.drain() {
            let Some(primary) = self.queries.primaries.get_mut(&address) else {
                continue;
            };
            let limit =
                primary.window.in_flight() + primary.window.room(zones_at(address), self.timeout);
            while primary.window.in_flight() < limit {
                let Some(job) = primary.next() else {
                    break;
                };
                let socket = if job.entry.primary.is_ipv4() {
                    self.ipv4.as_ref()
                } else {
                    self.ipv6.as_ref()
                };
                let resend_after = primary.window.timeout(INITIAL_TIMEOUT);
                match send(
                    socket,
                    &self.queries.pending,
                    &self.queries.share,
                    job,
                    tsig_keys,
                    resend_after,
                    self.timeout,
                ) {
                    Ok((key, probe)) => {
                        primary.window.departed();
                        self.queries.due.insert((probe.due, key));
                        self.queries.pending.insert(key, probe);
                    }
                    Err(failed) => {
                        let (job, error) = *failed;
                        completed.push(SecondarySoaProbeResult {
                            job,
                            result: Err(error),
                        });
                    }
                }
            }
        }
        self.queries.touched = touched;
        completed
    }
}

/// Signs and sends the zone's SOA query under an ID no other query out to its primary uses, to be
/// resent if unanswered `resend_after` and failed if unanswered `timeout`.
fn send(
    socket: Option<&UdpSocket>,
    pending: &HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
    share: &Share,
    job: SecondaryRefreshJob,
    tsig_keys: &TsigKeys,
    resend_after: Duration,
    timeout: Duration,
) -> Result<(SecondarySoaProbeKey, PendingSecondarySoa), Box<(SecondaryRefreshJob, String)>> {
    use onetdns_proto::RecordType;

    let tsig_key = tsig_keys.find(job.entry.tsig_key.as_deref()).cloned();
    if job.entry.tsig_key.is_some() && tsig_key.is_none() {
        return Err(Box::new((
            job,
            "Could not find the TSIG key for the secondary zone".to_string(),
        )));
    }
    let source = job.entry.primary_addr();
    let start_id = u16::from_ne_bytes(onetdns_core::random_array());
    let Some(key) = (0..=u16::MAX).find_map(|offset| {
        let key = SecondarySoaProbeKey {
            source,
            id: start_id.wrapping_add(offset),
        };
        (!pending.contains_key(&key)).then_some(key)
    }) else {
        return Err(Box::new((
            job,
            "No free SOA query IDs left for this primary".to_string(),
        )));
    };

    let mut query = onetdns_proto::Message::query(key.id, job.entry.name.clone(), RecordType::SOA);
    query.header.recursion_desired = false;
    let request_mac = match tsig_key.as_deref() {
        Some(tsig_key) => {
            match onetdns_dnssec::tsig::sign_message(&mut query, tsig_key, unix_now(), None) {
                Ok(mac) => Some(mac),
                Err(error) => {
                    return Err(Box::new((
                        job,
                        format!("Could not sign the SOA query: {error}"),
                    )));
                }
            }
        }
        None => None,
    };
    let wire = match query.try_encode() {
        Ok(wire) => wire,
        Err(error) => {
            return Err(Box::new((
                job,
                format!("Could not encode the SOA query: {error}"),
            )));
        }
    };
    let sent = Instant::now();
    let deadline = sent + timeout;
    let probe = PendingSecondarySoa {
        job,
        tsig_key,
        request_mac,
        wire,
        sent,
        resent: false,
        due: (sent + resend_after).min(deadline),
        deadline,
    };
    if let Err(error) = budget::pay(share, probe.bytes()) {
        return Err(Box::new((probe.job, error)));
    }
    if let Err(error) = transmit(socket, &probe.wire, source) {
        share.resize(probe.bytes(), 0);
        return Err(Box::new((probe.job, error)));
    }
    Ok((key, probe))
}

fn transmit(socket: Option<&UdpSocket>, wire: &[u8], to: SocketAddr) -> Result<(), String> {
    let Some(socket) = socket else {
        return Err("No UDP socket for SOA queries".to_string());
    };
    match socket.send_to(wire, to) {
        Ok(written) if written == wire.len() => Ok(()),
        Ok(_) => Err("SOA UDP query was only partly sent".to_string()),
        Err(error) => Err(format!("Could not send the SOA query: {error}")),
    }
}

fn soa_serial_from_response(
    response: &onetdns_proto::Message,
    request_id: u16,
    origin: &onetdns_proto::Name,
) -> Result<Option<u32>, String> {
    use onetdns_proto::{DnsClass, RData, RecordType, ResponseCode};

    if !soa_response_matches_question(response, request_id, origin)
        || !response.header.response
        || response.header.opcode != 0
        || response.header.rcode != ResponseCode::NoError.0
        || !response.header.authoritative
    {
        return Err("SOA response header or question does not match the request".to_string());
    }
    if response.header.truncated {
        return Ok(None);
    }
    let mut serials = response.answers.iter().filter_map(|record| {
        if record.name.eq_ignore_case(origin)
            && record.rtype == RecordType::SOA
            && record.class == DnsClass::IN
        {
            match &record.rdata {
                RData::Soa(soa) => Some(soa.serial),
                _ => None,
            }
        } else {
            None
        }
    });
    let serial = serials
        .next()
        .ok_or_else(|| "SOA response has no zone apex SOA".to_string())?;
    if serials.next().is_some() {
        return Err("SOA response has a duplicate apex SOA".to_string());
    }
    Ok(Some(serial))
}

/// None when `wire` is not the answer to query `id` about `origin`.
fn soa_answer(
    wire: &[u8],
    id: u16,
    origin: &onetdns_proto::Name,
) -> Option<Result<Option<u32>, String>> {
    let message = onetdns_proto::Message::parse(wire).ok()?;
    soa_response_matches_question(&message, id, origin)
        .then(|| soa_serial_from_response(&message, id, origin))
}

/// Otherwise a serial injected by someone else would be trusted.
fn soa_response_matches_question(
    response: &onetdns_proto::Message,
    request_id: u16,
    origin: &onetdns_proto::Name,
) -> bool {
    use onetdns_proto::{DnsClass, RecordType};

    response.header.id == request_id
        && response.questions.len() == 1
        && response.questions[0].name.eq_ignore_case(origin)
        && response.questions[0].qtype == RecordType::SOA
        && response.questions[0].qclass == DnsClass::IN
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/probe.rs"]
mod tests;
