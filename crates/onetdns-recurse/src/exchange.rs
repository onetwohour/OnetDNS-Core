use std::cmp::Reverse;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_forward::Encryption;
use onetdns_proto::{DnsClass, Edns, Header, Message, Name, Question, RecordType};

use crate::trace::rtrace;
use crate::{RecurseError, Recursor};

/// Most authorities answer within this; less doubles queries, more waits on silent ones.
pub(crate) const UNKNOWN_SERVER_PATIENCE: Duration = Duration::from_millis(400);

/// More would widen what DNSBomb-style attacks can make arrive at once.
pub(crate) const MAX_EXCHANGES_PER_QUERY: usize = 2;

#[derive(Clone, Copy)]
pub(crate) enum Over {
    Encrypted(Encryption),
    Plain,
    Tcp,
}

#[derive(Clone, Copy)]
pub(crate) struct Rung {
    pub(crate) endpoint: SocketAddr,
    pub(crate) over: Over,
    pub(crate) rank: (u8, u64),
}

impl Rung {
    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(self.over, Over::Encrypted(_))
    }

    pub(crate) fn patience(&self, usual: Option<Duration>) -> Duration {
        let patience = usual.unwrap_or(UNKNOWN_SERVER_PATIENCE);
        match self.over {
            Over::Encrypted(encryption) => patience * encryption.round_trips_on_new_connection(),
            Over::Plain | Over::Tcp => patience,
        }
    }
}

/// Scheduling delay alone can exceed three times a near server's RTT.
const MIN_SERVER_PATIENCE: Duration = Duration::from_millis(100);

const TIMEOUT_SHARES: usize = 4;
const MIN_SERVER_TIMEOUT: Duration = Duration::from_millis(300);

impl Recursor {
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

    /// RFC 6298: three times the first measurement.
    pub(crate) fn answers_within(&self, ip: IpAddr) -> Option<Duration> {
        let rtt = Duration::from_millis(u64::from(self.srtt(ip)?));
        Some((rtt * 3).max(MIN_SERVER_PATIENCE))
    }

    pub(crate) fn server_patience(&self, ip: IpAddr) -> Duration {
        self.answers_within(ip).unwrap_or(UNKNOWN_SERVER_PATIENCE)
    }

    pub(crate) fn per_server_timeout(&self, rungs: &[Rung], lookups: usize) -> Duration {
        let servers = rungs.iter().filter(|rung| !rung.is_encrypted()).count();
        let shares = (servers + lookups).clamp(1, TIMEOUT_SHARES);
        (self.timeout / shares as u32).max(MIN_SERVER_TIMEOUT)
    }
}

/// A validating client behind this server needs the signatures, so DO is always set.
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

/// A forger must guess the case too, besides the ID and the port.
pub(crate) fn randomize_name_case(name: &Name) -> Name {
    // A name is at most 255 octets long, so each has a bit.
    let bits = onetdns_core::ephemeral_random_array::<32>();
    name.with_case(|at| bits[at / 8] >> (at % 8) & 1 == 1)
}

#[cfg(test)]
#[path = "../tests/unit/exchange.rs"]
mod tests;
