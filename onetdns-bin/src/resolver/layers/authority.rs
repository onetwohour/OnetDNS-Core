use std::sync::Arc;

use onetdns_authority::ZoneStore;
use onetdns_core::{Snapshot, SnapshotCell};
use onetdns_proto::Message;

pub struct AuthorityLayer {
    store: Arc<SnapshotCell<ZoneStore>>,
}

impl AuthorityLayer {
    pub fn new(store: Arc<SnapshotCell<ZoneStore>>) -> Self {
        AuthorityLayer { store }
    }

    pub(crate) fn zones(&self) -> Snapshot<ZoneStore> {
        self.store.load()
    }

    pub(crate) fn answer(&self, req: &Message) -> Option<Message> {
        let q = req.questions.first()?;
        let store = self.zones();
        let response = if req.dnssec_ok() {
            store.query_signed(&q.name, q.qtype)
        } else {
            store.query(&q.name, q.qtype)
        };
        Some(authority_message(req, response?))
    }
}

pub(crate) fn authority_message(req: &Message, resp: onetdns_authority::Response) -> Message {
    let mut m = Message::default();
    m.header.id = req.header.id;
    m.header.response = true;
    m.header.opcode = req.header.opcode;
    m.header.recursion_desired = req.header.recursion_desired;
    m.header.authoritative = resp.authoritative;
    m.header.rcode = resp.rcode as u16;
    m.questions = req.questions.clone();
    m.answers = resp.answers;
    m.authorities = resp.authority;
    m.additionals = resp.additional;
    m
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/authority.rs"]
mod tests;
