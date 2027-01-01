use std::time::Instant;

use onetdns_core::poll::Poller;
use onetdns_proto::{Message, Name, Record, RecordType};

use crate::reactor::{Reactor, Resolved};
use crate::{RecurseError, Recursor};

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

    pub fn timeout(&self) -> std::time::Duration {
        self.timeout
    }

    pub fn resolve_query(
        &self,
        qname: &Name,
        qtype: RecordType,
        cd: bool,
    ) -> Result<Resolved, RecurseError> {
        self.run(qname, qtype, self.validates(cd))
    }

    pub fn fetch_zone_dnskey(&self, zone: &Name) -> Result<Vec<Record>, RecurseError> {
        let resolved = self.run(zone, RecordType::DNSKEY, false)?;
        Ok(resolved.message.answers)
    }
}

#[cfg(test)]
#[path = "../tests/unit/resolve.rs"]
mod tests;
