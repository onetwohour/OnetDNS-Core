//! Resolving on the caller's thread.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use onetdns_core::poll::Poller;
use onetdns_proto::{Message, Name, Record, RecordType};

use crate::reactor::Reactor;
use crate::walk::ZoneStep;
use crate::{RecurseError, Recursor};

/// Total outgoing queries one client query may cause: an absolute counter against delegation
/// chasing and NS address resolution feeding each other (NXNSAttack), like BIND's
/// max-recursion-queries. The normal worst case is about half of it.
pub const MAX_TOTAL_QUERIES: usize = 256;

pub struct Resolved {
    pub message: Message,
    pub servers: NameServers,
    pub answered_by: Option<SocketAddr>,
}

/// The name servers of the zones the name asked for was found through.
pub struct NameServers(pub(crate) Vec<ZoneStep>);

impl NameServers {
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.0.iter().flat_map(|step| &step.ns_names)
    }

    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let servers = self.0.iter().flat_map(|step| &step.servers);
        servers.map(|server| server.ip())
    }
}

impl Recursor {
    fn run(
        &self,
        qname: &Name,
        qtype: RecordType,
        validate: bool,
    ) -> Result<Resolved, RecurseError> {
        let poller = Poller::new().map_err(|_| RecurseError::Busy)?;
        let mut reactor = Reactor::new(&poller);
        let mut now = Instant::now();
        reactor.submit(self, qname.clone(), qtype, validate, 0, now);
        let mut ready = Vec::new();
        loop {
            reactor.advance(self, &ready, now);
            if let Some(completion) = reactor.done.pop() {
                return completion.result;
            }
            let left = reactor
                .next_wake()
                .map(|at| at.saturating_duration_since(Instant::now()));
            poller
                .wait(&mut ready, left)
                .map_err(|_| RecurseError::Busy)?;
            now = Instant::now();
        }
    }

    pub fn resolve(&self, qname: &Name, qtype: RecordType) -> Result<Message, RecurseError> {
        let resolved = self.run(qname, qtype, self.validates(false))?;
        Ok(resolved.message)
    }

    /// For a client, `cd` being the CD bit of its query.
    pub fn resolve_query(
        &self,
        qname: &Name,
        qtype: RecordType,
        cd: bool,
    ) -> Result<Resolved, RecurseError> {
        self.run(qname, qtype, self.validates(cd))
    }

    /// The DNSKEY RRset of `zone` and its signatures, for anchor updates, which check them.
    pub fn fetch_zone_dnskey(&self, zone: &Name) -> Result<Vec<Record>, RecurseError> {
        let resolved = self.run(zone, RecordType::DNSKEY, false)?;
        Ok(resolved.message.answers)
    }
}

#[cfg(test)]
#[path = "../tests/unit/resolve.rs"]
mod tests;
