use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_authority::budget;
use onetdns_core::memory::{map_entry_bytes, queue_room, tree_bytes, Share};
use onetdns_core::poll::{Interest, Poller, Watch};
use onetdns_core::tcp::INITIAL_TIMEOUT;
use onetdns_core::{shrink_if_sparse, unix_now};
use onetdns_dnssec::tsig::TsigKey;

use super::{SecondaryRefreshJob, XferEntry};
use crate::tsig::TsigKeys;
use crate::window::Window;

#[derive(Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct SecondarySoaProbeKey {
    source: SocketAddr,
    id: u16,
}

struct PendingSecondarySoa {
    job: SecondaryRefreshJob,
    tsig_key: Option<Arc<TsigKey>>,
    request_mac: Option<Vec<u8>>,
    /// Resent as is, so the answer to any copy is its answer.
    wire: Vec<u8>,
    sent: Instant,
    /// It holds no place in the window and does not time the round trip (Karn's rule).
    resent: bool,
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
    /// None when the answer was cut short, and the transfer must tell.
    pub(super) result: Result<Option<u32>, String>,
}

#[derive(Default)]
struct Primary {
    window: Window,
    /// NOTIFY'd zones and zones not held go before `background`.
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

struct Queries {
    pending: HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
    due: BTreeSet<(Instant, SecondarySoaProbeKey)>,
    primaries: HashMap<SocketAddr, Primary>,
    /// Primaries given a zone or a free place: the only ones that can send.
    touched: HashSet<SocketAddr>,
    share: Share,
}

impl Queries {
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

/// A socket per zone would run out of handles with many zones.
pub(super) struct SecondarySoaProber {
    ipv4: Option<UdpSocket>,
    ipv6: Option<UdpSocket>,
    watches: [Watch; 2],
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
            watches: Default::default(),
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

    /// Not while no query is out, or a late answer would keep them ready.
    pub(super) fn watch(&mut self, poller: &Poller, tags: [u32; 2]) -> std::io::Result<()> {
        let sockets = [&self.ipv4, &self.ipv6];
        for ((socket, watch), tag) in sockets.into_iter().zip(&mut self.watches).zip(tags) {
            match socket {
                None => {}
                Some(socket) if self.queries.pending.is_empty() => watch.end(poller, socket)?,
                Some(socket) => watch.follow(poller, socket, Interest::Read, tag)?,
            }
        }
        Ok(())
    }

    pub(super) fn wake_at(&self, now: Instant) -> Option<Instant> {
        if !self.queries.touched.is_empty() {
            return Some(now);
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

    /// At most one datagram per query out, so a flood cannot hold up other work.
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
                    // The MAC matched, so asking again cannot help until a clock is fixed.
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

    /// One unanswered gives up its place, so a lost query does not hold back the rest.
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

    pub(super) fn poll(
        &mut self,
        tsig_keys: &TsigKeys,
        now: Instant,
        zones_at: impl Fn(SocketAddr) -> usize,
    ) -> Vec<SecondarySoaProbeResult> {
        let mut completed = Vec::new();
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
            let mut room = primary.window.room(zones_at(address), self.timeout);
            let socket = if address.is_ipv4() {
                self.ipv4.as_ref()
            } else {
                self.ipv6.as_ref()
            };
            while room > 0 {
                let primary = self.queries.primaries.get_mut(&address);
                let Some(job) = primary.and_then(Primary::next) else {
                    break;
                };
                match send(&mut self.queries, socket, job, tsig_keys, now, self.timeout) {
                    Ok(()) => room -= 1,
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

fn send(
    queries: &mut Queries,
    socket: Option<&UdpSocket>,
    job: SecondaryRefreshJob,
    tsig_keys: &TsigKeys,
    now: Instant,
    timeout: Duration,
) -> Result<(), Box<(SecondaryRefreshJob, String)>> {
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
        (!queries.pending.contains_key(&key)).then_some(key)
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
    let window = &mut queries.primaries.entry(source).or_default().window;
    let deadline = now + timeout;
    let probe = PendingSecondarySoa {
        job,
        tsig_key,
        request_mac,
        wire,
        sent: now,
        resent: false,
        due: (now + window.timeout(INITIAL_TIMEOUT)).min(deadline),
        deadline,
    };
    if let Err(error) = budget::pay(&queries.share, probe.bytes()) {
        return Err(Box::new((probe.job, error)));
    }
    if let Err(error) = transmit(socket, &probe.wire, source) {
        queries.share.resize(probe.bytes(), 0);
        return Err(Box::new((probe.job, error)));
    }
    window.departed();
    queries.due.insert((probe.due, key));
    queries.pending.insert(key, probe);
    Ok(())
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
    use onetdns_proto::{Question, RecordType};

    let sent = Question::new(origin.clone(), RecordType::SOA);
    let echoed = |question: &Question| question.eq_ignore_case(&sent);
    response.header.id == request_id && response.question.as_ref().is_some_and(echoed)
}

#[cfg(test)]
#[path = "../../tests/unit/secondary/probe.rs"]
mod tests;
