//! SOA serial queries for many zones over one UDP socket per address family.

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
    deadline: std::time::Instant,
}

pub(super) struct SecondarySoaProbeResult {
    pub(super) job: SecondaryRefreshJob,
    pub(super) result: Result<u32, String>,
}

/// Asks the serials of many zones over a few sockets; a socket per zone would run out of handles
/// with many zones.
pub(super) struct SecondarySoaProber {
    ipv4: Option<std::net::UdpSocket>,
    ipv6: Option<std::net::UdpSocket>,
    pending: std::collections::HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
}

impl SecondarySoaProber {
    pub(super) fn new(entries: &[XferEntry]) -> std::io::Result<Self> {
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
            pending: std::collections::HashMap::new(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&SecondaryRefreshJob) -> bool) {
        self.pending.retain(|_, probe| keep(&probe.job));
    }

    pub(super) fn start(
        &mut self,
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
        let source = std::net::SocketAddr::new(job.entry.primary, job.entry.port);
        let start_id = u16::from_ne_bytes(onetdns_core::random_array());
        let Some(key) = (0..=u16::MAX).find_map(|offset| {
            let key = SecondarySoaProbeKey {
                source,
                id: start_id.wrapping_add(offset),
            };
            (!self.pending.contains_key(&key)).then_some(key)
        }) else {
            return Err(Box::new((
                job,
                "No free SOA query IDs left for this primary".to_string(),
            )));
        };

        let mut query =
            onetdns_proto::Message::query(key.id, job.entry.name.clone(), RecordType::SOA);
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
        let socket = if source.is_ipv4() {
            self.ipv4.as_ref()
        } else {
            self.ipv6.as_ref()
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
        self.pending.insert(
            key,
            PendingSecondarySoa {
                job,
                tsig_key,
                request_mac,
                deadline: std::time::Instant::now() + timeout,
            },
        );
        Ok(())
    }

    fn receive_socket(
        socket: &std::net::UdpSocket,
        tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
        pending: &mut std::collections::HashMap<SecondarySoaProbeKey, PendingSecondarySoa>,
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
            let message =
                if let Some(tsig_key) = probe.tsig_key.and_then(|index| tsig_keys.get(index)) {
                    onetdns_dnssec::tsig::verify_wire(
                        &wire[..length],
                        tsig_key,
                        unix_now(),
                        probe.request_mac.as_deref(),
                    )
                    .ok()
                    .and_then(|(stripped, _)| onetdns_proto::Message::parse(&stripped).ok())
                } else {
                    onetdns_proto::Message::parse(&wire[..length]).ok()
                };
            let Some(message) = message else { continue };
            let origin = &probe.job.entry.name;
            if !soa_response_matches_question(&message, key.id, origin) {
                continue;
            }
            let result = soa_serial_from_response(&message, key.id, origin);
            let Some(probe) = pending.remove(&key) else {
                continue;
            };
            completed.push(SecondarySoaProbeResult {
                job: probe.job,
                result,
            });
        }
    }

    /// Collects responses and drops queries past their deadline.
    pub(super) fn poll(
        &mut self,
        tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
    ) -> Vec<SecondarySoaProbeResult> {
        let mut completed = Vec::new();
        if let Some(socket) = &self.ipv4 {
            Self::receive_socket(socket, tsig_keys, &mut self.pending, &mut completed);
        }
        if let Some(socket) = &self.ipv6 {
            Self::receive_socket(socket, tsig_keys, &mut self.pending, &mut completed);
        }
        let now = std::time::Instant::now();
        let expired: Vec<SecondarySoaProbeKey> = self
            .pending
            .iter()
            .filter_map(|(key, probe)| (probe.deadline <= now).then_some(*key))
            .collect();
        for key in expired {
            if let Some(probe) = self.pending.remove(&key) {
                completed.push(SecondarySoaProbeResult {
                    job: probe.job,
                    result: Err("SOA query timed out".to_string()),
                });
            }
        }
        completed
    }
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
