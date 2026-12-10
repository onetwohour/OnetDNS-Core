//! SOA serial queries for many zones over one UDP socket per address family, paced per primary.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::unix_now;
use onetdns_dnssec::tsig::TsigKey;

use super::{SecondaryRefreshJob, XferEntry};
use crate::zones::tsig::TsigKeys;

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
    sent: Instant,
    deadline: Instant,
}

pub(super) struct SecondarySoaProbeResult {
    pub(super) job: SecondaryRefreshJob,
    pub(super) result: Result<u32, String>,
}

/// Queries one primary can tell apart.
const QUERY_IDS: usize = 1 << 16;

/// One primary's queries in flight, how long its answers take, and the zones waiting their turn.
#[derive(Default)]
struct Primary {
    in_flight: usize,
    /// From sending a query to handling its answer, smoothed as RFC 6298 smooths round trips.
    round_trip: Option<Duration>,
    /// NOTIFY'd zones and zones not held go before `background`; each in the order they came due.
    priority: VecDeque<SecondaryRefreshJob>,
    background: VecDeque<SecondaryRefreshJob>,
}

impl Primary {
    /// The fewest queries in flight that still ask `zones` zones within `timeout` at this round
    /// trip (Little's law), so zones due together are spread over the timeout instead of sent at
    /// once. One until the first answer; the query IDs cap it.
    fn window(&self, zones: usize, timeout: Duration) -> usize {
        let Some(round_trip) = self.round_trip else {
            return 1;
        };
        let needed = (zones as u128)
            .saturating_mul(round_trip.as_nanos())
            .div_ceil(timeout.as_nanos().max(1));
        usize::try_from(needed)
            .unwrap_or(QUERY_IDS)
            .clamp(1, QUERY_IDS)
    }

    /// A query left flight, answered after `round_trip` or not at all.
    fn landed(&mut self, round_trip: Option<Duration>) {
        self.in_flight = self.in_flight.saturating_sub(1);
        if let Some(sample) = round_trip {
            self.round_trip = Some(
                self.round_trip
                    .map_or(sample, |smoothed| smoothed * 7 / 8 + sample / 8),
            );
        }
    }
}

/// The queries out, by key and by deadline, and the primaries they and the waiting zones go to, so
/// a round works only on the queries it answers, times out or sends.
#[derive(Default)]
struct Queries {
    pending: HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
    /// Each query out once, by its deadline.
    deadlines: BTreeSet<(Instant, SecondarySoaProbeKey)>,
    primaries: HashMap<SocketAddr, Primary>,
    /// Primaries given a zone or a free place since they last sent: the only ones that can send.
    touched: HashSet<SocketAddr>,
}

impl Queries {
    /// Takes the query out of flight, answered at `answered` or given up.
    fn land(
        &mut self,
        key: &SecondarySoaProbeKey,
        answered: Option<Instant>,
    ) -> Option<PendingSecondarySoa> {
        let probe = self.pending.remove(key)?;
        self.deadlines.remove(&(probe.deadline, *key));
        if let Some(primary) = self.primaries.get_mut(&key.source) {
            primary.landed(answered.map(|at| at.saturating_duration_since(probe.sent)));
        }
        self.touched.insert(key.source);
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
            queries: Queries::default(),
        })
    }

    /// Queries out and zones waiting their turn.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        let waiting: usize = self
            .queries
            .primaries
            .values()
            .map(|primary| primary.priority.len() + primary.background.len())
            .sum();
        self.queries.pending.len() + waiting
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
    /// the last `poll`, else when the next query out times out.
    pub(super) fn wake_at(&self) -> Option<Instant> {
        if !self.queries.touched.is_empty() {
            return Some(Instant::now());
        }
        self.queries
            .deadlines
            .first()
            .map(|&(deadline, _)| deadline)
    }

    /// Queries out to `primary`, without the zones waiting their turn.
    #[cfg(test)]
    pub(super) fn in_flight(&self, primary: SocketAddr) -> usize {
        self.queries
            .pending
            .keys()
            .filter(|key| key.source == primary)
            .count()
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
            primary.priority.retain(&mut keep);
            primary.background.retain(&mut keep);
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

    /// Collects answers and drops queries past their deadline, then sends waiting queries while
    /// their primaries have room. `zones_at` is how many zones a primary serves.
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
        while self
            .queries
            .deadlines
            .first()
            .is_some_and(|&(deadline, _)| deadline <= now)
        {
            let Some((_, key)) = self.queries.deadlines.pop_first() else {
                break;
            };
            if let Some(probe) = self.queries.land(&key, None) {
                completed.push(SecondarySoaProbeResult {
                    job: probe.job,
                    result: Err("SOA query timed out".to_string()),
                });
            }
        }
        // Taken out and put back empty, so the set keeps its room across rounds.
        let mut touched = std::mem::take(&mut self.queries.touched);
        for address in touched.drain() {
            let Some(primary) = self.queries.primaries.get_mut(&address) else {
                continue;
            };
            let window = primary.window(zones_at(address), self.timeout);
            while primary.in_flight < window {
                let Some(job) = primary
                    .priority
                    .pop_front()
                    .or_else(|| primary.background.pop_front())
                else {
                    break;
                };
                let socket = if job.entry.primary.is_ipv4() {
                    self.ipv4.as_ref()
                } else {
                    self.ipv6.as_ref()
                };
                match send(socket, &self.queries.pending, job, tsig_keys, self.timeout) {
                    Ok((key, probe)) => {
                        primary.in_flight += 1;
                        self.queries.deadlines.insert((probe.deadline, key));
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

/// Signs and sends the zone's SOA query under an ID no other query out to its primary uses.
fn send(
    socket: Option<&UdpSocket>,
    pending: &HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
    job: SecondaryRefreshJob,
    tsig_keys: &TsigKeys,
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
    let Some(socket) = socket else {
        return Err(Box::new((job, "No UDP socket for SOA queries".to_string())));
    };
    match socket.send_to(&wire, source) {
        Ok(written) if written == wire.len() => {}
        Ok(_) => {
            return Err(Box::new((
                job,
                "SOA UDP query was only partly sent".to_string(),
            )));
        }
        Err(error) => {
            return Err(Box::new((
                job,
                format!("Could not send the SOA query: {error}"),
            )));
        }
    }
    let sent = Instant::now();
    Ok((
        key,
        PendingSecondarySoa {
            job,
            tsig_key,
            request_mac,
            sent,
            deadline: sent + timeout,
        },
    ))
}

fn soa_serial_from_response(
    response: &onetdns_proto::Message,
    request_id: u16,
    origin: &onetdns_proto::Name,
) -> Result<u32, String> {
    use onetdns_proto::{DnsClass, RData, RecordType, ResponseCode};

    if !soa_response_matches_question(response, request_id, origin)
        || !response.header.response
        || response.header.opcode != 0
        || response.header.rcode != ResponseCode::NoError.0
        || !response.header.authoritative
        || response.header.truncated
    {
        return Err("SOA response header or question does not match the request".to_string());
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
    Ok(serial)
}

/// None when `wire` is not the answer to query `id` about `origin`.
fn soa_answer(wire: &[u8], id: u16, origin: &onetdns_proto::Name) -> Option<Result<u32, String>> {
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
mod tests;
