use std::cmp::Reverse;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_forward::{Encryption, MIN_PATIENCE};
use onetdns_proto::labels::MAX_NAME_LEN;
use onetdns_proto::{opt_head, Message, Name, Question, RecordType, EMPTY_OPT_LEN};

use crate::infra::{Health, DEFAULT_RTT_MS};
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
    pub(crate) health: Health,
    pub(crate) srtt: Option<u32>,
}

impl Rung {
    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(self.over, Over::Encrypted(_))
    }

    pub(crate) fn patience(&self) -> Duration {
        let patience = answers_within(self.srtt).unwrap_or(UNKNOWN_SERVER_PATIENCE);
        match self.over {
            Over::Encrypted(encryption) => patience * encryption.round_trips_on_new_connection(),
            Over::Plain | Over::Tcp => patience,
        }
    }
}

/// RFC 6298: three times the first measurement.
pub(crate) fn answers_within(srtt: Option<u32>) -> Option<Duration> {
    let rtt = Duration::from_millis(u64::from(srtt?));
    Some((rtt * 3).max(MIN_PATIENCE))
}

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
        rungs.reserve_exact(servers.len());
        let mut may_ask = false;
        // Backwards, as the sort leaves equals in place.
        for &endpoint in servers.iter().rev() {
            let ip = endpoint.ip();
            if !self.server_eligible(ip) {
                continue;
            }
            may_ask = true;
            let Some(health) = self.health(ip, zone, now) else {
                continue;
            };
            let srtt = self.srtt(ip);
            rungs.push(Rung {
                endpoint,
                over: Over::Plain,
                health,
                srtt,
            });
            let known = self.opportunistic;
            if let Some(route) = known.and_then(|routes| routes.route(ip, now)) {
                rungs.push(Rung {
                    endpoint: route.endpoint,
                    over: Over::Encrypted(route.encryption),
                    health,
                    srtt,
                });
            }
        }
        rungs.sort_by_key(|rung| {
            Reverse((
                !rung.is_encrypted(),
                rung.health,
                self.prefers_other_family(rung.endpoint.is_ipv6()),
                rung.srtt.unwrap_or(DEFAULT_RTT_MS),
            ))
        });
        if !rungs.is_empty() {
            return Ok(());
        }
        if !may_ask {
            return Err(RecurseError::NoReachableNs);
        }
        rtrace!(
            "Every nameserver of {} failed repeatedly; not asking until its backoff ends",
            zone.to_ascii_lower()
        );
        Err(RecurseError::NoResponse)
    }

    pub(crate) fn server_patience(&self, ip: IpAddr) -> Duration {
        answers_within(self.srtt(ip)).unwrap_or(UNKNOWN_SERVER_PATIENCE)
    }

    pub(crate) fn per_server_timeout(&self, rungs: &[Rung], lookups: usize) -> Duration {
        let servers = rungs.iter().filter(|rung| !rung.is_encrypted()).count();
        let shares = (servers + lookups).clamp(1, TIMEOUT_SHARES);
        (self.timeout / shares as u32).max(MIN_SERVER_TIMEOUT)
    }
}

const HEADER: [u8; 12] = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1];

/// A validating client behind this server needs the signatures, so DO is always set.
const OPT: [u8; EMPTY_OPT_LEN] = opt_head(onetdns_forward::UPSTREAM_UDP_PAYLOAD, true, 0);

pub(crate) type Case = [u8; (MAX_NAME_LEN + 1) / 8];

/// Each resend is the same.
pub(crate) struct Asked {
    pub(crate) id: u16,
    pub(crate) question: Question,
    case: Option<Case>,
}

impl Asked {
    pub(crate) const MAX_BYTES: usize = HEADER.len() + MAX_NAME_LEN + 4 + OPT.len();

    pub(crate) fn new(name: Name, qtype: RecordType, case: Option<Case>) -> Self {
        Self {
            id: u16::from_le_bytes(onetdns_core::ephemeral_random_array()),
            question: Question::new(name, qtype),
            case,
        }
    }

    fn name<'a>(&self, out: &'a mut [u8]) -> &'a [u8] {
        let name = self.question.name.as_uncompressed_wire();
        let out = &mut out[..name.len()];
        out.copy_from_slice(name);
        if let Some(case) = &self.case {
            for (at, octet) in out.iter_mut().enumerate() {
                *octet = match case[at / 8] >> (at % 8) & 1 {
                    1 => octet.to_ascii_uppercase(),
                    _ => octet.to_ascii_lowercase(),
                };
            }
        }
        out
    }

    pub(crate) fn wire<'a>(&self, out: &'a mut [u8; Self::MAX_BYTES]) -> &'a [u8] {
        let Question { qtype, qclass, .. } = &self.question;
        out[..HEADER.len()].copy_from_slice(&HEADER);
        out[..2].copy_from_slice(&self.id.to_be_bytes());
        let mut len = HEADER.len() + self.name(&mut out[HEADER.len()..]).len();
        for part in [&qtype.0.to_be_bytes()[..], &qclass.0.to_be_bytes(), &OPT] {
            out[len..len + part.len()].copy_from_slice(part);
            len += part.len();
        }
        &out[..len]
    }

    pub(crate) fn message(&self) -> Message {
        let mut wire = [0; Self::MAX_BYTES];
        Message::parse(self.wire(&mut wire)).expect("A query written here parses")
    }

    pub(crate) fn is_answered_by(&self, reply: &Message) -> bool {
        onetdns_forward::answers(&self.question, reply, Some(self.id))
    }

    pub(crate) fn is_name_echoed_by(&self, reply: &Message) -> bool {
        let echo = reply.question.as_ref();
        echo.is_some_and(|echo| {
            echo.name.as_uncompressed_wire() == self.name(&mut [0; MAX_NAME_LEN])
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/exchange.rs"]
mod tests;
