//! The queries sent to a zone's servers: which server is asked next, how, and for how long.

use std::cmp::Reverse;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_forward::Encryption;
use onetdns_proto::{DnsClass, Edns, Header, Message, Name, Question, RecordType};

use crate::trace::rtrace;
use crate::{RecurseError, Recursor};

/// Wait for a new server before also asking the next. Most authorities answer over UDP within
/// this; shorter doubles queries to every new server, longer wastes that much on a silent one.
pub(crate) const UNKNOWN_SERVER_PATIENCE: Duration = Duration::from_millis(400);

/// Two suffice to wait on a slow server while asking the next. More would widen what a worker
/// keeps in flight, which DNSBomb-style attacks use to make answers arrive at once.
pub(crate) const MAX_EXCHANGES_PER_QUERY: usize = 2;

#[derive(Clone, Copy)]
pub(crate) enum Over {
    Encrypted(Encryption),
    /// UDP, or TCP where the network intercepts UDP 53.
    Plain,
    /// After a reply over UDP that was cut short or did not echo the name's case.
    Tcp,
}

/// One exchange a query may make with a server.
#[derive(Clone, Copy)]
pub(crate) struct Rung {
    pub(crate) endpoint: SocketAddr,
    pub(crate) over: Over,
    /// As `Recursor::rank` gives it.
    pub(crate) rank: (u8, u64),
}

impl Rung {
    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(self.over, Over::Encrypted(_))
    }

    /// How long it is waited on before the next is asked too. `usual` is how long its server's
    /// answers take, if that is known. A new encrypted connection costs more round trips than the
    /// query alone.
    pub(crate) fn patience(&self, usual: Option<Duration>) -> Duration {
        let patience = usual.unwrap_or(UNKNOWN_SERVER_PATIENCE);
        match self.over {
            Over::Encrypted(encryption) => patience * encryption.round_trips_on_new_connection(),
            Over::Plain | Over::Tcp => patience,
        }
    }
}

/// Even a near server can exceed three times its RTT from scheduling delay alone; this keeps that
/// from sending every query twice.
const MIN_SERVER_PATIENCE: Duration = Duration::from_millis(100);

const TIMEOUT_SHARES: usize = 4;
const MIN_SERVER_TIMEOUT: Duration = Duration::from_millis(300);

impl Recursor {
    /// The exchanges a query may make with the servers of `zone`, the next one last: over
    /// encryption with those known to answer that way, then in plaintext with each, both by rank.
    /// `NoReachableNs` when policy or address family leaves no server to ask. `NoResponse`, for
    /// which the bin moves to `fallback_upstreams`, when every one is down.
    pub(crate) fn rungs(
        &self,
        servers: &[SocketAddr],
        zone: &Name,
        now: Instant,
        rungs: &mut Vec<Rung>,
    ) -> Result<(), RecurseError> {
        rungs.clear();
        // Backwards, as the sort leaves equals in place.
        for &endpoint in servers.iter().rev() {
            let Some(rank) = self.rank(endpoint.ip(), zone, now) else {
                continue;
            };
            rungs.push(Rung {
                endpoint,
                over: Over::Plain,
                rank,
            });
            let known = self.opportunistic;
            if let Some(route) = known.and_then(|routes| routes.route(endpoint.ip())) {
                rungs.push(Rung {
                    endpoint: route.endpoint,
                    over: Over::Encrypted(route.encryption),
                    rank,
                });
            }
        }
        rungs.sort_by_key(|rung| Reverse((!rung.is_encrypted(), rung.rank)));
        if !rungs.is_empty() {
            return Ok(());
        }
        if !servers
            .iter()
            .any(|server| self.server_eligible(server.ip()))
        {
            return Err(RecurseError::NoReachableNs);
        }
        rtrace!(
            "Every nameserver of {} failed repeatedly; not asking until its backoff ends",
            zone.to_ascii_lower()
        );
        Err(RecurseError::NoResponse)
    }

    /// How long a server's answers take: three times the measured RTT, the retransmission timeout
    /// RFC 6298 sets after the first measurement; normal jitter stays below it. None before that.
    pub(crate) fn answers_within(&self, ip: IpAddr) -> Option<Duration> {
        let rtt = Duration::from_millis(u64::from(self.srtt(ip)?));
        Some((rtt * 3).max(MIN_SERVER_PATIENCE))
    }

    /// How long a server is waited on before the next is asked too.
    pub(crate) fn server_patience(&self, ip: IpAddr) -> Duration {
        self.answers_within(ip).unwrap_or(UNKNOWN_SERVER_PATIENCE)
    }

    /// The query timeout shared among the servers of `rungs` and the `lookups` that may find more.
    pub(crate) fn per_server_timeout(&self, rungs: &[Rung], lookups: usize) -> Duration {
        let servers = rungs.iter().filter(|rung| !rung.is_encrypted()).count();
        let shares = (servers + lookups).clamp(1, TIMEOUT_SHARES);
        (self.timeout / shares as u32).max(MIN_SERVER_TIMEOUT)
    }
}

/// RD is not set. DO always is: a validating client behind this server needs the signatures even
/// when this server does not check them, and they are left out for clients that did not set DO.
pub(crate) fn make_query(qname: &Name, qtype: RecordType) -> Message {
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
            dnssec_ok: true,
            options: vec![],
        }
        .try_to_record()
        .unwrap(),
    );
    m
}

/// The answer echoes the case pattern, so a forger must also guess it besides the ID and port.
pub(crate) fn randomize_name_case(name: &Name) -> Name {
    // A name is at most 255 octets long, so each has a bit.
    let bits = onetdns_core::ephemeral_random_array::<32>();
    name.with_case(|at| bits[at / 8] >> (at % 8) & 1 == 1)
}

#[cfg(test)]
#[path = "../tests/unit/exchange.rs"]
mod tests;
