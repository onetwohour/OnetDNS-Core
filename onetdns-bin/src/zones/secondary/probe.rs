//! SOA serial queries for many zones over one UDP socket per address family, paced per primary.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use onetdns_core::unix_now;

use super::{SecondaryRefreshJob, XferEntry};
use crate::zones::tsig;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct SecondarySoaProbeKey {
    /// The response is matched by this socket and the query ID.
    source: std::net::SocketAddr,
    id: u16,
}

struct PendingSecondarySoa {
    job: SecondaryRefreshJob,
    tsig_key: Option<usize>,
    request_mac: Option<Vec<u8>>,
    sent: std::time::Instant,
    deadline: std::time::Instant,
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
    /// From sending a query to handling its answer, smoothed as RFC 6298 smooths round trips. The
    /// task's wait between rounds is part of it, as it is part of how long a query holds its place.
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

/// Asks the serials of many zones over a few sockets; a socket per zone would run out of handles
/// with many zones.
pub(super) struct SecondarySoaProber {
    ipv4: Option<std::net::UdpSocket>,
    ipv6: Option<std::net::UdpSocket>,
    timeout: Duration,
    pending: HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
    primaries: HashMap<std::net::SocketAddr, Primary>,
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
            pending: HashMap::new(),
            primaries: HashMap::new(),
        })
    }

    /// Queries out and zones waiting their turn.
    pub(super) fn len(&self) -> usize {
        let waiting: usize = self
            .primaries
            .values()
            .map(|primary| primary.priority.len() + primary.background.len())
            .sum();
        self.pending.len() + waiting
    }

    /// Queries out to `primary`, without the zones waiting their turn.
    #[cfg(test)]
    pub(super) fn in_flight(&self, primary: std::net::SocketAddr) -> usize {
        self.pending
            .keys()
            .filter(|key| key.source == primary)
            .count()
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&SecondaryRefreshJob) -> bool) {
        let primaries = &mut self.primaries;
        self.pending.retain(|key, probe| {
            let kept = keep(&probe.job);
            if !kept {
                if let Some(primary) = primaries.get_mut(&key.source) {
                    primary.landed(None);
                }
            }
            kept
        });
        for primary in self.primaries.values_mut() {
            primary.priority.retain(&mut keep);
            primary.background.retain(&mut keep);
        }
    }

    /// Puts the zone in line at its primary; `poll` sends the query once the primary has room.
    pub(super) fn start(&mut self, job: SecondaryRefreshJob) {
        let primary = self.primaries.entry(job.entry.primary_addr()).or_default();
        if job.priority {
            primary.priority.push_back(job);
        } else {
            primary.background.push_back(job);
        }
    }

    fn receive_socket(
        socket: &std::net::UdpSocket,
        tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
        now: std::time::Instant,
        pending: &mut HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
        primaries: &mut HashMap<std::net::SocketAddr, Primary>,
        completed: &mut Vec<SecondarySoaProbeResult>,
    ) {
        let mut wire = [0u8; 65_535];
        loop {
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
            let Some(probe) = pending.get(&key) else {
                continue;
            };
            let origin = &probe.job.entry.name;
            let result = match probe.tsig_key.and_then(|index| tsig_keys.get(index)) {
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
            let Some(probe) = pending.remove(&key) else {
                continue;
            };
            if let Some(primary) = primaries.get_mut(&key.source) {
                primary.landed(Some(now.saturating_duration_since(probe.sent)));
            }
            completed.push(SecondarySoaProbeResult {
                job: probe.job,
                result,
            });
        }
    }

    /// Collects answers and drops queries past their deadline, then sends waiting queries while
    /// their primaries have room. `zones_at` is how many zones a primary serves.
    pub(super) fn poll(
        &mut self,
        tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
        zones_at: impl Fn(std::net::SocketAddr) -> usize,
    ) -> Vec<SecondarySoaProbeResult> {
        let mut completed = Vec::new();
        let now = std::time::Instant::now();
        for socket in [&self.ipv4, &self.ipv6].into_iter().flatten() {
            Self::receive_socket(
                socket,
                tsig_keys,
                now,
                &mut self.pending,
                &mut self.primaries,
                &mut completed,
            );
        }
        let expired: Vec<SecondarySoaProbeKey> = self
            .pending
            .iter()
            .filter_map(|(key, probe)| (probe.deadline <= now).then_some(*key))
            .collect();
        for key in expired {
            if let Some(probe) = self.pending.remove(&key) {
                if let Some(primary) = self.primaries.get_mut(&key.source) {
                    primary.landed(None);
                }
                completed.push(SecondarySoaProbeResult {
                    job: probe.job,
                    result: Err("SOA query timed out".to_string()),
                });
            }
        }
        for (&address, primary) in &mut self.primaries {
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
                match send(socket, &mut self.pending, job, tsig_keys, self.timeout) {
                    Ok(()) => primary.in_flight += 1,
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
        completed
    }
}

/// Signs and sends the zone's SOA query under an ID no other query out to its primary uses.
fn send(
    socket: Option<&std::net::UdpSocket>,
    pending: &mut HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
    job: SecondaryRefreshJob,
    tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
    timeout: Duration,
) -> Result<(), Box<(SecondaryRefreshJob, String)>> {
    use onetdns_proto::RecordType;

    let tsig_key = tsig::find(tsig_keys, job.entry.tsig_key.as_deref())
        .and_then(|wanted| tsig_keys.iter().position(|key| std::ptr::eq(key, wanted)));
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
    let request_mac = match tsig_key.and_then(|index| tsig_keys.get(index)) {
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
    let sent = std::time::Instant::now();
    pending.insert(
        key,
        PendingSecondarySoa {
            job,
            tsig_key,
            request_mac,
            sent,
            deadline: sent + timeout,
        },
    );
    Ok(())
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
