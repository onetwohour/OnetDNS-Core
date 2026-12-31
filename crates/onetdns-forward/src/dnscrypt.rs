use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::flight::{FlightTable, Joined};
use onetdns_core::{Snapshot, SnapshotCell};
use onetdns_dnscrypt::client::{best_certificate, Certificate, Session, QUERY_OVERHEAD};
use onetdns_dnscrypt::relay;
use onetdns_proto::{Edns, Message, Name, RData, RecordType};

use crate::deadline::{deadline_after, INITIAL_RTO};
use crate::udp::udp_roundtrip;
use crate::{validate_response, ForwardError};

/// The protocol draft suggests refreshing hourly.
const CERT_REFRESH_SECS: u32 = 3_600;

/// Halfway to its end if sooner, so retries come faster as the end nears.
fn next_refresh(now: u32, ts_end: u32) -> u32 {
    now.saturating_add(CERT_REFRESH_SECS.min(ts_end.saturating_sub(now) / 2))
}

/// The answer may be no larger than the query; the draft allows starting here.
const UDP_QUERY_START: usize = 512;

/// The largest multiple of the packet step that does not fragment.
const UDP_QUERY_MAX: usize =
    onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD as usize / UDP_QUERY_STEP * UDP_QUERY_STEP;

const UDP_QUERY_STEP: usize = 64;

pub(crate) struct Server<'a> {
    pub(crate) addr: SocketAddr,
    pub(crate) provider_name: &'a str,
    pub(crate) public_key: &'a [u8; 32],
    pub(crate) relay: Option<SocketAddr>,
}

impl Server<'_> {
    fn route<'p>(&self, packet: &'p [u8]) -> (SocketAddr, Cow<'p, [u8]>) {
        match self.relay {
            Some(relay) => (relay, Cow::Owned(relay::wrap(self.addr, packet))),
            None => (self.addr, Cow::Borrowed(packet)),
        }
    }
}

struct Active {
    session: Session,
    ts_end: u32,
    refresh_at: AtomicU32,
}

#[derive(Clone, Default)]
pub struct DnscryptState(Arc<State>);

impl PartialEq for DnscryptState {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for DnscryptState {}

/// Prints no session keys.
impl std::fmt::Debug for DnscryptState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnscryptState")
    }
}

struct State {
    active: OnceLock<SnapshotCell<Active>>,
    refreshing: AtomicBool,
    fetches: FlightTable<(), Result<(), ForwardError>>,
    /// 0 until a truncated answer first grows it.
    udp_query_len: AtomicUsize,
}

impl Default for State {
    fn default() -> Self {
        Self {
            active: OnceLock::new(),
            refreshing: AtomicBool::new(false),
            fetches: FlightTable::new(|| Err(ForwardError::Timeout)),
            udp_query_len: AtomicUsize::new(0),
        }
    }
}

fn unix_now() -> u32 {
    u32::try_from(onetdns_core::unix_now()).unwrap_or(u32::MAX)
}

impl State {
    fn session(
        &self,
        server: &Server<'_>,
        deadline: Instant,
    ) -> Result<Snapshot<Active>, ForwardError> {
        let now = unix_now();
        let Some(held) = self.held(now) else {
            return self.first(server, deadline);
        };
        if now < held.refresh_at.load(Ordering::Relaxed)
            || self.refreshing.swap(true, Ordering::AcqRel)
        {
            return Ok(held);
        }
        let fetched = self.fetch(server, deadline);
        self.refreshing.store(false, Ordering::Release);
        fetched.or_else(|_| {
            held.refresh_at
                .store(next_refresh(unix_now(), held.ts_end), Ordering::Relaxed);
            Ok(held)
        })
    }

    fn held(&self, now: u32) -> Option<Snapshot<Active>> {
        self.active
            .get()
            .map(SnapshotCell::load)
            .filter(|active| now <= active.ts_end)
    }

    fn first(
        &self,
        server: &Server<'_>,
        deadline: Instant,
    ) -> Result<Snapshot<Active>, ForwardError> {
        let leader = match self.fetches.join(()) {
            Joined::Leader(leader) => leader,
            Joined::Follower(follower) => {
                let wait = deadline.saturating_duration_since(Instant::now());
                follower.wait(wait).unwrap_or(Err(ForwardError::Timeout))?;
                return self.held(unix_now()).ok_or(ForwardError::Timeout);
            }
            Joined::Alone => return self.fetch(server, deadline),
        };
        // A flight that landed after this query looked may have kept one.
        let fetched = match self.held(unix_now()) {
            Some(held) => Ok(held),
            None => self.fetch(server, deadline),
        };
        leader.finish(&fetched.as_ref().map(|_| ()).map_err(Clone::clone));
        fetched
    }

    fn fetch(
        &self,
        server: &Server<'_>,
        deadline: Instant,
    ) -> Result<Snapshot<Active>, ForwardError> {
        let active = fetch_certificate(server, deadline)
            .and_then(|cert| {
                let session = Session::new(&cert).ok_or(ForwardError::BadResponse)?;
                Ok(Arc::new(Active {
                    session,
                    ts_end: cert.ts_end,
                    refresh_at: AtomicU32::new(next_refresh(unix_now(), cert.ts_end)),
                }))
            })
            .inspect_err(|error| {
                crate::note_upstream_connect_failure(
                    "dnscrypt",
                    server.addr,
                    server.provider_name,
                    error,
                );
            })?;
        match self.active.get() {
            Some(cell) => cell.store(active.clone()),
            None => {
                let _ = self.active.set(SnapshotCell::new(active.clone()));
            }
        }
        Ok(Snapshot::from(active))
    }

    fn udp_query_len(&self) -> usize {
        self.udp_query_len
            .load(Ordering::Relaxed)
            .max(UDP_QUERY_START)
    }

    fn grow_udp_query(&self, sent: usize) {
        let grown = (sent + UDP_QUERY_STEP).min(UDP_QUERY_MAX);
        self.udp_query_len.fetch_max(grown, Ordering::Relaxed);
    }
}

pub(crate) fn exchange(
    server: Server<'_>,
    DnscryptState(state): &DnscryptState,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    patience: Duration,
) -> Result<Message, ForwardError> {
    let deadline = deadline_after(timeout);
    let active = state.session(&server, deadline)?;
    let answer = |plain: Vec<u8>| {
        Message::parse(&plain)
            .ok()
            .filter(|response| validate_response(request, response, Some(wire_id)).is_ok())
    };

    let udp_len = state.udp_query_len();
    let (packet, nonce) = active.session.seal(wire, udp_len);
    let (dest, packet) = server.route(&packet);
    let response = udp_roundtrip(dest, &packet, deadline, patience, |bytes| {
        active.session.open(bytes, &nonce).and_then(answer)
    })?;
    if !response.header.truncated {
        return Ok(response);
    }
    state.grow_udp_query(udp_len);

    let tcp_len = if server.relay.is_some() {
        // The relay passes it on over UDP, where the answer may be no larger than the query.
        relay::MAX_PACKET
    } else {
        // Hides the query's length on TCP, where the answer's size does not depend on it.
        let extra = usize::from(onetdns_core::ephemeral_random_array::<1>()[0] % 4) * 64;
        QUERY_OVERHEAD + wire.len() + 1 + extra
    };
    let (packet, nonce) = active.session.seal(wire, tcp_len);
    let (dest, packet) = server.route(&packet);
    let bytes = tcp_roundtrip(dest, &packet, deadline)?;
    active
        .session
        .open(&bytes, &nonce)
        .and_then(answer)
        .ok_or(ForwardError::BadResponse)
}

/// The spec falls back to TCP on any UDP failure, so UDP gets only part of the time.
fn fetch_certificate(server: &Server<'_>, deadline: Instant) -> Result<Certificate, ForwardError> {
    let name = Name::from_str(server.provider_name).map_err(|_| ForwardError::BadResponse)?;
    let id = crate::next_id();
    let mut query = Message::query(id, name, RecordType::TXT);
    if server.relay.is_some() {
        // A relay passes back nothing larger than the lookup.
        let opt = Edns::default()
            .try_to_record()
            .map_err(|_| ForwardError::BadResponse)?;
        query.additionals.push(opt);
        query
            .pad_to(UDP_QUERY_MAX)
            .map_err(|_| ForwardError::BadResponse)?;
    }
    let wire = query.try_encode().map_err(|_| ForwardError::BadResponse)?;
    let (dest, wire) = server.route(&wire);
    let valid = |response: Message| {
        validate_response(&query, &response, Some(id))
            .is_ok()
            .then_some(response)
    };

    let over_udp = udp_roundtrip(
        dest,
        &wire,
        deadline_after(INITIAL_RTO).min(deadline),
        INITIAL_RTO,
        |bytes| Message::parse_udp_reply(bytes).and_then(valid),
    );
    let response = match over_udp {
        Ok(response) if !response.header.truncated => response,
        _ => {
            let bytes = tcp_roundtrip(dest, &wire, deadline)?;
            Message::parse(&bytes)
                .ok()
                .and_then(valid)
                .ok_or(ForwardError::BadResponse)?
        }
    };
    let certificates: Vec<Vec<u8>> = response
        .answers
        .iter()
        .filter(|record| record.name.eq_ignore_case(&query.questions[0].name))
        .filter_map(|record| match &record.rdata {
            RData::Txt(chunks) => Some(chunks.concat()),
            _ => None,
        })
        .collect();
    best_certificate(
        certificates.iter().map(Vec::as_slice),
        server.public_key,
        unix_now(),
    )
    .ok_or_else(|| {
        ForwardError::Io(format!(
            "No valid DNSCrypt certificate signed by the stamp's key among {} offered",
            certificates.len()
        ))
    })
}

/// DNSCrypt servers close after answering.
fn tcp_roundtrip(
    dest: SocketAddr,
    packet: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, ForwardError> {
    let len = u16::try_from(packet.len()).map_err(|_| ForwardError::BadResponse)?;
    let mut stream = crate::connect::connect_upstream(dest, deadline)?;
    let mut framed = Vec::with_capacity(2 + packet.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(packet);
    stream.write_all(&framed)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut body)?;
    Ok(body)
}

#[cfg(test)]
#[path = "../tests/unit/dnscrypt.rs"]
mod tests;
