use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_dnscrypt::client::{best_certificate, Certificate, Session, QUERY_OVERHEAD};
use onetdns_dnscrypt::{relay, CLIENT_NONCE_LEN};
use onetdns_proto::{Edns, Message, Name, RData, RecordType};
use onetdns_tls::TrustStore;

use crate::deadline::{deadline_after, INITIAL_RTO};
use crate::framing::framed;
use crate::sealed::{Fetched, Sealing};
use crate::trust::TlsCacheScope;
use crate::udp::udp_roundtrip;
use crate::{validate_response, ForwardError};

/// The protocol draft suggests refreshing hourly.
const CERT_REFRESH: Duration = Duration::from_secs(3_600);

/// The answer may be no larger than the query; the draft allows starting here.
const UDP_QUERY_START: usize = 512;

/// The largest multiple of the packet step that does not fragment.
const UDP_QUERY_MAX: usize =
    onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD as usize / UDP_QUERY_STEP * UDP_QUERY_STEP;

const UDP_QUERY_STEP: usize = 64;

pub(crate) struct Server {
    to: SocketAddr,
    behind: Option<SocketAddr>,
    provider_name: String,
    public_key: [u8; 32],
    udp_query_len: AtomicUsize,
}

pub(crate) struct Pending {
    nonce: [u8; CLIENT_NONCE_LEN],
    len: usize,
}

impl Server {
    pub(crate) fn new(
        to: SocketAddr,
        behind: Option<SocketAddr>,
        provider_name: String,
        public_key: [u8; 32],
    ) -> Self {
        Self {
            to,
            behind,
            provider_name,
            public_key,
            udp_query_len: AtomicUsize::new(UDP_QUERY_START),
        }
    }

    fn route(&self, packet: Vec<u8>) -> Vec<u8> {
        match self.behind {
            Some(resolver) => relay::wrap(resolver, &packet),
            None => packet,
        }
    }

    fn tcp_query_len(&self, query: usize) -> usize {
        if self.behind.is_some() {
            // The relay passes it on over UDP, where the answer may be no larger than the query.
            return relay::MAX_PACKET;
        }
        // Hides the query's length on TCP, where the answer's size does not depend on it.
        let extra = usize::from(onetdns_core::ephemeral_random_array::<1>()[0] % 4) * 64;
        QUERY_OVERHEAD + query + 1 + extra
    }

    /// The spec falls back to TCP on any UDP failure, so UDP gets only part of the time.
    fn certificate(&self, deadline: Instant) -> Result<Certificate, ForwardError> {
        let name = Name::from_str(&self.provider_name).map_err(|_| ForwardError::BadResponse)?;
        let id = crate::next_id();
        let mut query = Message::query(id, name, RecordType::TXT);
        if self.behind.is_some() {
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
        let (to, wire) = (self.to, self.route(wire));
        let valid = |response: Message| {
            validate_response(&query, &response, Some(id))
                .is_ok()
                .then_some(response)
        };

        let over_udp = udp_roundtrip(
            to,
            &wire,
            deadline_after(INITIAL_RTO).min(deadline),
            INITIAL_RTO,
            |bytes| Message::parse_udp_reply(bytes, None).and_then(valid),
        );
        let response = match over_udp {
            Ok(response) if !response.header.truncated => response,
            _ => Message::parse(&tcp_roundtrip(to, &wire, deadline)?)
                .ok()
                .and_then(valid)
                .ok_or(ForwardError::BadResponse)?,
        };
        let certificates: Vec<Vec<u8>> = response
            .answers
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::Txt(chunks) => Some(chunks.concat()),
                _ => None,
            })
            .collect();
        let offered = certificates.iter().map(Vec::as_slice);
        best_certificate(offered, &self.public_key, unix_now()).ok_or_else(|| {
            ForwardError::Io(format!(
                "No valid DNSCrypt certificate signed by the stamp's key among {} offered",
                certificates.len()
            ))
        })
    }
}

impl Sealing for Server {
    type Key = Session;
    type Pending = Pending;

    const PROTOCOL: &'static str = "dnscrypt";
    const SENDS_ID: bool = true;

    fn server(&self) -> (SocketAddr, &str) {
        (self.behind.unwrap_or(self.to), &self.provider_name)
    }

    /// Halfway to its end if sooner, so there is time for more tries.
    fn fetch(
        &self,
        _: &Arc<TrustStore>,
        _: TlsCacheScope,
        deadline: Instant,
    ) -> Result<Fetched<Session>, ForwardError> {
        let certificate = self.certificate(deadline)?;
        let session = Session::new(&certificate).ok_or(ForwardError::BadResponse)?;
        let left = certificate.ts_end.saturating_sub(unix_now());
        let left = Duration::from_secs(left.into());
        Ok(Fetched::expiring(session, left, CERT_REFRESH.min(left / 2)))
    }

    fn seal(
        &self,
        session: &Session,
        query: &[u8],
        over_udp: bool,
    ) -> Result<(Vec<u8>, Pending), ForwardError> {
        let len = if over_udp {
            self.udp_query_len.load(Ordering::Relaxed)
        } else {
            self.tcp_query_len(query.len())
        };
        let (packet, nonce) = session.seal(query, len);
        Ok((self.route(packet), Pending { nonce, len }))
    }

    fn open(
        &self,
        session: &Session,
        pending: &Pending,
        answer: &[u8],
    ) -> Result<Vec<u8>, ForwardError> {
        session
            .open(answer, &pending.nonce)
            .ok_or(ForwardError::BadResponse)
    }

    fn cut_short(&self, pending: &Pending) {
        let longer = (pending.len + UDP_QUERY_STEP).min(UDP_QUERY_MAX);
        self.udp_query_len.fetch_max(longer, Ordering::Relaxed);
    }
}

fn unix_now() -> u32 {
    u32::try_from(onetdns_core::unix_now()).unwrap_or(u32::MAX)
}

/// DNSCrypt servers close after answering.
fn tcp_roundtrip(
    to: SocketAddr,
    packet: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, ForwardError> {
    let mut stream = crate::connect::connect_upstream(to, deadline)?;
    stream.write_all(&framed(packet)?)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut body)?;
    Ok(body)
}

#[cfg(test)]
#[path = "../tests/unit/dnscrypt.rs"]
mod tests;
