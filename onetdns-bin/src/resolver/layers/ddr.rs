use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use onetdns_proto::{DnsClass, Message, Name, RData, Record, RecordType};

use super::{answer_message, outcome_to_option};
use crate::native::{negative_soa, ResolveOutcome, Resolver};

/// RFC 9460.
const SVCB_KEY_ALPN: u16 = 1;

/// RFC 9460.
const SVCB_KEY_PORT: u16 = 3;

/// RFC 9461.
const SVCB_KEY_DOHPATH: u16 = 7;

/// RFC 9540. Its value is empty.
const SVCB_KEY_OHTTP: u16 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdrEndpoint {
    /// Lower is tried first.
    pub priority: u16,
    pub alpn: &'static [&'static str],
    pub port: u16,
    pub dohpath: Option<String>,
    pub ohttp: bool,
}

impl DdrEndpoint {
    /// In ascending key order, as SVCB and DNR both require.
    pub fn svc_params(&self) -> Result<Vec<(u16, Box<[u8]>)>, String> {
        let mut params: Vec<(u16, Box<[u8]>)> = Vec::with_capacity(4);
        let mut alpn = Vec::new();
        for id in self.alpn {
            let bytes = id.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(format!("DDR ALPN identifier '{id}' has an invalid length"));
            }
            alpn.push(bytes.len() as u8);
            alpn.extend_from_slice(bytes);
        }
        params.push((SVCB_KEY_ALPN, alpn.into_boxed_slice()));
        params.push((SVCB_KEY_PORT, Box::from(self.port.to_be_bytes().as_slice())));
        if let Some(path) = &self.dohpath {
            params.push((SVCB_KEY_DOHPATH, Box::from(path.as_bytes())));
        }
        if self.ohttp {
            params.push((SVCB_KEY_OHTTP, Box::default()));
        }
        Ok(params)
    }
}

pub struct DdrLayer {
    inner: Arc<dyn Resolver>,
    owner: Name,
    /// An empty NOERROR needs an SOA (RFC 2308), which resolver.arpa owns.
    apex: Name,
    records: Vec<Record>,
    local_ttl: Arc<AtomicU32>,
}

impl DdrLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        name: &str,
        endpoints: &[DdrEndpoint],
        local_ttl: Arc<AtomicU32>,
    ) -> Result<Option<Self>, String> {
        if endpoints.is_empty() {
            return Ok(None);
        }
        let owner = Name::from_str("_dns.resolver.arpa")
            .map_err(|error| format!("Could not build the DDR name: {error}"))?;
        let target = Name::from_str(name).map_err(|error| {
            format!("Could not turn ddr_name '{name}' into a DNS name: {error}")
        })?;
        let mut records = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            records.push(Record::new(
                owner.clone(),
                0,
                RData::Svcb {
                    priority: endpoint.priority,
                    target: target.clone(),
                    params: endpoint.svc_params()?.into_boxed_slice(),
                },
            ));
        }
        let apex = Name::from_str("resolver.arpa")
            .map_err(|error| format!("Could not build the resolver.arpa name: {error}"))?;
        Ok(Some(DdrLayer {
            inner,
            owner,
            apex,
            records,
            local_ttl,
        }))
    }
}

impl Resolver for DdrLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    /// resolver.arpa is special-use and must not leak upstream.
    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if let Some(q) = req.questions.first() {
            if q.qclass == DnsClass::IN && q.name.eq_ignore_case(&self.owner) {
                let ttl = self.local_ttl.load(Ordering::Acquire);
                let answers = if q.qtype == RecordType::SVCB {
                    self.records
                        .iter()
                        .map(|record| {
                            let mut record = record.clone();
                            record.name = q.name.clone();
                            record.ttl = ttl;
                            record
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, answers);
                response.header.authoritative = true;
                if response.answers.is_empty() {
                    response.authorities.push(negative_soa(
                        self.apex.clone(),
                        self.apex.clone(),
                        self.apex.clone(),
                        ttl,
                    ));
                }
                return ResolveOutcome::Response(response);
            }
        }
        self.inner.resolve_outcome(req)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/ddr.rs"]
mod tests;
