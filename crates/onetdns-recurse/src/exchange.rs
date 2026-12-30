//! Asks a zone's servers: randomized name case, staggered attempts, and deadlines.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_proto::{DnsClass, Edns, Header, Message, Name, Question, RecordType};

use crate::response::response_usable_for_iteration;
use crate::trace::rtrace;
use crate::{RecurseError, Recursor};

/// Wait for a new server before also asking the next. Most authorities answer over UDP within
/// this; shorter doubles queries to every new server, longer wastes that much on a silent one.
pub(crate) const UNKNOWN_SERVER_PATIENCE: Duration = Duration::from_millis(400);

/// Two suffice to wait on a slow server while asking the next. More would widen what a worker
/// keeps in flight, which DNSBomb-style attacks use to make answers arrive at once.
pub(crate) const MAX_EXCHANGES_PER_QUERY: usize = 2;

/// One exchange a query may make with a server.
#[derive(Clone, Copy)]
struct Rung {
    server: SocketAddr,
    encrypted: Option<onetdns_forward::EncryptedRoute>,
}

/// Even a near server can exceed three times its RTT from scheduling delay alone; this keeps that
/// from sending every query twice.
const MIN_SERVER_PATIENCE: Duration = Duration::from_millis(100);

const TIMEOUT_SHARES: usize = 4;
const MIN_SERVER_TIMEOUT: Duration = Duration::from_millis(300);

impl Recursor {
    /// Asks the most responsive servers first. An answer that does not match this server's query is
    /// skipped but kept as a last resort. With 0x20 on, the question must match case for case: that
    /// check is what rejects forged answers. Each server gets a share of the time, or the first
    /// could spend the whole deadline.
    pub(crate) fn query_any(
        &self,
        servers: &[SocketAddr],
        q: &Message,
        zone: &Name,
        deadline: Instant,
    ) -> Result<Message, RecurseError> {
        self.query_any_reserving(servers, q, zone, deadline, 0)
    }

    /// Like `query_any`, but reserves time for `reserve` name servers not yet resolved. After a
    /// server's patience it asks the next while still waiting, and uses whichever usable answer
    /// comes first: abandoning a slightly slow server would drop its answer just before it arrives,
    /// and waiting to the end would let one slow server take the rest. Name server resolution stops
    /// at the first usable address, so the list is short; dividing time among those few would let
    /// one dead server keep the remaining names from being tried.
    ///
    /// Servers known to answer over encryption are asked that way before any server is asked in
    /// plaintext, which follows once they fail or outlast their patience; both count against the
    /// same deadline and in-flight cap.
    ///
    /// A server left unasked for want of a socket is not held against it, and without an answer
    /// the query fails with `Busy`: the others failing then proves nothing about the name.
    #[expect(clippy::too_many_lines)]
    pub(crate) fn query_any_reserving(
        &self,
        servers: &[SocketAddr],
        q: &Message,
        zone: &Name,
        deadline: Instant,
        reserve: usize,
    ) -> Result<Message, RecurseError> {
        let mut fallback: Option<Message> = None;

        let mut sent = q.clone();
        self.apply_outgoing_case(&mut sent);

        let ordered = self.ask_order(servers, zone)?;
        let rungs = self.rungs(&ordered);

        let per_exchange_deadline = Instant::now().checked_add(self.timeout).unwrap_or(deadline);
        let deadline = deadline.min(per_exchange_deadline);
        let per_server = self.per_server_timeout(ordered.len() + reserve);
        let request = std::sync::Arc::new(sent);
        let mut flying: [Option<(usize, onetdns_forward::AuthorityQuery)>;
            MAX_EXCHANGES_PER_QUERY] = [const { None }; MAX_EXCHANGES_PER_QUERY];
        let mut started: Vec<Option<Instant>> = vec![None; rungs.len()];
        let mut skipped = vec![false; rungs.len()];
        let mut unasked = false;
        let mut next = 0;
        let mut ask_next_at = Instant::now();

        // Each exchange times out inside the deadline, so past it the loop only collects them.
        loop {
            while skipped.get(next) == Some(&true) {
                next += 1;
            }
            let now = Instant::now();
            let asking = now < deadline;
            let in_flight = flying.iter().flatten().count();
            if !asking && in_flight == 0 {
                if next < rungs.len() {
                    rtrace!(
                        "Ran out of time before asking some of the {} servers: name={}",
                        servers.len(),
                        request
                            .questions
                            .first()
                            .map(|q| q.name.to_ascii_lower())
                            .unwrap_or_default()
                    );
                }
                break;
            }
            if asking
                && next < rungs.len()
                && (in_flight == 0 || (now >= ask_next_at && in_flight < MAX_EXCHANGES_PER_QUERY))
            {
                let rung = rungs[next];
                let attempt_timeout = per_server.min(deadline - now);
                let query = self.start_attempt(rung, &request, attempt_timeout);
                if let Some(slot) = flying.iter_mut().find(|slot| slot.is_none()) {
                    *slot = Some((next, query));
                }
                started[next] = Some(now);
                next += 1;
                ask_next_at = now + self.rung_patience(rung).min(per_server);
                continue;
            }
            if in_flight == 0 {
                break;
            }
            let finished = flying.iter_mut().find_map(|slot| {
                let (idx, query) = slot.as_mut()?;
                let result = query.poll()?;
                let idx = *idx;
                *slot = None;
                Some((idx, result))
            });
            let Some((idx, result)) = finished else {
                let mut wake =
                    if asking && next < rungs.len() && in_flight < MAX_EXCHANGES_PER_QUERY {
                        ask_next_at.min(deadline)
                    } else {
                        deadline
                    };
                for (_, query) in flying.iter().flatten() {
                    wake = wake.min(query.deadline());
                }
                onetdns_forward::wait_any(flying.iter().flatten().map(|(_, query)| query), wake);
                continue;
            };
            let rung = rungs[idx];
            let s = rung.server;
            let target = rung.encrypted.map_or(s, |route| route.endpoint);
            let elapsed = started[idx]
                .take()
                .map_or(Duration::ZERO, |at| at.elapsed());
            match result {
                Ok(r) => {
                    if self.caps_for_id && !questions_case_exact(&r.questions, &request.questions) {
                        rtrace!(
                            "{} did not echo the query name case; dropping: sent={}, got={}",
                            target,
                            request
                                .questions
                                .first()
                                .map(|q| q.name.to_string())
                                .unwrap_or_default(),
                            r.questions
                                .first()
                                .map(|q| q.name.to_string())
                                .unwrap_or_default()
                        );
                        if rung.encrypted.is_none() {
                            self.infra_fail(s.ip(), zone);
                        }
                        ask_next_at = Instant::now();
                        continue;
                    }
                    if rung.encrypted.is_some() {
                        // The server answered; asking it again in plaintext gets the same answer.
                        if let Some(plain) = rungs
                            .iter()
                            .position(|r| r.server == s && r.encrypted.is_none())
                        {
                            skipped[plain] = true;
                        }
                    }
                    if response_usable_for_iteration(&r, &request, zone) {
                        match rung.encrypted {
                            // The time may include a handshake, so it is no RTT sample.
                            Some(_) => self.infra_answered(s.ip(), zone),
                            None => {
                                self.infra_success(s.ip(), zone, elapsed);
                                // Probing the zone's other servers too finds the ones the next
                                // query can ask over encryption.
                                if let Some(encryption) = self.opportunistic {
                                    encryption.probe(s.ip(), &request);
                                    for other in ordered.iter().filter(|other| other.ip() != s.ip())
                                    {
                                        encryption.probe(other.ip(), &request);
                                    }
                                }
                            }
                        }
                        self.record_unanswered(&rungs, &started);
                        return Ok(r);
                    }

                    self.infra_protocol_error(s.ip(), zone);
                    fallback = Some(r);
                    ask_next_at = Instant::now();
                }
                Err(error) => {
                    rtrace!(
                        "No answer from {}: name={}, type={:?}, error={:?}",
                        target,
                        request
                            .questions
                            .first()
                            .map(|q| q.name.to_ascii_lower())
                            .unwrap_or_default(),
                        request.questions.first().map(|q| q.qtype),
                        error
                    );
                    if error == onetdns_forward::ForwardError::Busy {
                        unasked = true;
                    } else if rung.encrypted.is_none() {
                        // A failed encryption says nothing about the server in plaintext, which is
                        // asked next.
                        self.infra_fail(s.ip(), zone);
                    }
                    ask_next_at = Instant::now();
                }
            }
        }
        self.record_unanswered(&rungs, &started);
        fallback.ok_or(if unasked {
            RecurseError::Busy
        } else {
            RecurseError::NoResponse
        })
    }

    /// The servers known to answer over encryption, asked that way, then every server in
    /// plaintext; each part in the given order.
    fn rungs(&self, ordered: &[SocketAddr]) -> Vec<Rung> {
        let encrypted = ordered.iter().filter_map(|&server| {
            let route = self.opportunistic?.route(server.ip())?;
            Some(Rung {
                server,
                encrypted: Some(route),
            })
        });
        let plain = ordered.iter().map(|&server| Rung {
            server,
            encrypted: None,
        });
        encrypted.chain(plain).collect()
    }

    /// A new encrypted connection costs more round trips than the query alone.
    fn rung_patience(&self, rung: Rung) -> Duration {
        let patience = self.server_patience(rung.server.ip());
        match rung.encrypted {
            Some(route) => patience * route.encryption.round_trips_on_new_connection(),
            None => patience,
        }
    }

    /// Asks one server without holding the thread, so the caller can ask the next while it waits.
    /// The transport is chosen per exchange, since UDP 53 interception may be detected
    /// mid-resolution and a UDP query after that gets no answer.
    fn start_attempt(
        &self,
        rung: Rung,
        request: &std::sync::Arc<Message>,
        timeout: Duration,
    ) -> onetdns_forward::AuthorityQuery {
        let (server, transport) = match rung.encrypted {
            Some(route) => (route.endpoint, route.transport()),
            None if self.authority_over_tcp() => {
                (rung.server, onetdns_forward::AuthorityTransport::Tcp)
            }
            None => (rung.server, onetdns_forward::AuthorityTransport::Udp),
        };
        onetdns_forward::AuthorityQuery::start(
            server,
            request,
            timeout,
            transport,
            self.caps_for_id,
        )
    }

    /// Records the RTT of servers abandoned before answering as at least the time waited. An
    /// encrypted wait may include a handshake, so it is no RTT sample; one that outlasted its
    /// patience drops the encrypted route instead, so later queries do not wait on it.
    fn record_unanswered(&self, rungs: &[Rung], started: &[Option<Instant>]) {
        for (rung, at) in rungs.iter().zip(started) {
            let Some(at) = at else { continue };
            match (rung.encrypted, self.opportunistic) {
                (None, _) => self.record_rtt_at_least(rung.server.ip(), at.elapsed()),
                (Some(route), Some(encryption)) if at.elapsed() >= self.rung_patience(*rung) => {
                    encryption.outlasted(route);
                }
                (Some(_), _) => {}
            }
        }
    }

    /// Three times the measured RTT, the retransmission timeout RFC 6298 sets after the first
    /// measurement; normal jitter stays below it.
    pub(crate) fn server_patience(&self, ip: IpAddr) -> Duration {
        match self.srtt(ip) {
            Some(ms) => Duration::from_millis(u64::from(ms) * 3).max(MIN_SERVER_PATIENCE),
            None => UNKNOWN_SERVER_PATIENCE,
        }
    }

    /// How long one of `candidates` servers is waited on: the query timeout shared among them, but
    /// among no more than `TIMEOUT_SHARES`, and never under `MIN_SERVER_TIMEOUT`.
    pub(crate) fn per_server_timeout(&self, candidates: usize) -> Duration {
        (self.timeout / candidates.clamp(1, TIMEOUT_SHARES) as u32).max(MIN_SERVER_TIMEOUT)
    }

    /// `NoReachableNs` when policy or address family leaves no server to ask. `NoResponse` when
    /// every candidate is down after repeated failures: reported as a transport failure so the bin
    /// moves to `fallback_upstreams`.
    pub(crate) fn ask_order(
        &self,
        servers: &[SocketAddr],
        zone: &Name,
    ) -> Result<Vec<SocketAddr>, RecurseError> {
        let eligible: Vec<SocketAddr> = servers
            .iter()
            .copied()
            .filter(|server| self.server_eligible(server.ip()))
            .collect();
        if eligible.is_empty() {
            return Err(RecurseError::NoReachableNs);
        }
        let ordered = self.order_by_infra(&eligible, zone);
        if ordered.is_empty() {
            rtrace!(
                "Every nameserver of {} failed repeatedly; not asking until its backoff ends",
                zone.to_ascii_lower()
            );
            return Err(RecurseError::NoResponse);
        }
        Ok(ordered)
    }
}

/// RD is not set.
pub(crate) fn make_query(qname: &Name, qtype: RecordType, do_bit: bool) -> Message {
    let mut m = Message {
        header: Header {
            id: 0,
            recursion_desired: false,
            ..Default::default()
        },
        questions: vec![Question {
            name: qname.clone(),
            qtype,
            qclass: DnsClass::IN,
        }],
        ..Default::default()
    };
    m.additionals.push(
        Edns {
            udp_payload: onetdns_forward::UPSTREAM_UDP_PAYLOAD,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: do_bit,
            options: vec![],
        }
        .try_to_record()
        .unwrap(),
    );
    m
}

/// The answer echoes the case pattern, so a forger must also guess it besides the ID and port.
pub(crate) fn randomize_name_case(name: &Name) -> Name {
    let mut bits = onetdns_core::ephemeral_random_array::<32>();
    let mut idx = 0usize;
    let labels: Vec<Vec<u8>> = name
        .labels()
        .iter()
        .map(|l| {
            l.iter()
                .map(|&b| {
                    if b.is_ascii_alphabetic() {
                        if idx >= bits.len() * 8 {
                            bits = onetdns_core::ephemeral_random_array::<32>();
                            idx = 0;
                        }
                        let bit = (bits[idx / 8] >> (idx % 8)) & 1;
                        idx += 1;
                        if bit == 1 {
                            b.to_ascii_uppercase()
                        } else {
                            b.to_ascii_lowercase()
                        }
                    } else {
                        b
                    }
                })
                .collect()
        })
        .collect();
    Name::from_labels(labels).unwrap_or_else(|_| name.clone())
}

/// Improves upstream cache hits.
pub(crate) fn lowercase_name(name: &Name) -> Name {
    Name::from_labels(
        name.labels()
            .iter()
            .map(|l| l.to_ascii_lowercase())
            .collect(),
    )
    .unwrap_or_else(|_| name.clone())
}

/// The 0x20 check; ignoring case would remove the defense entirely.
pub(crate) fn questions_case_exact(resp: &[Question], sent: &[Question]) -> bool {
    if resp.len() != sent.len() {
        return false;
    }
    resp.iter().zip(sent).all(|(a, b)| {
        a.qtype == b.qtype
            && a.qclass == b.qclass
            && a.name.labels().len() == b.name.labels().len()
            && a.name
                .labels()
                .iter()
                .zip(b.name.labels())
                .all(|(x, y)| x == y)
    })
}

#[cfg(test)]
#[path = "../tests/unit/exchange.rs"]
mod tests;
