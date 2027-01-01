use std::collections::BTreeMap;
use std::sync::Mutex;

use onetdns_core::MutexExt;
use onetdns_proto::{Message, RData, Record, RecordType};

use super::answer_message;

const LABEL: &[u8] = b"\x0f_acme-challenge";

static PENDING: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

fn key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

pub fn publish(name: &str, value: &str) {
    PENDING.lock_recover().insert(key(name), value.to_string());
}

/// Run once the challenge ends, or the name keeps answering the value.
pub fn withdraw(name: &str) {
    PENDING.lock_recover().remove(&key(name));
}

pub struct AcmeChallengeLayer;

impl AcmeChallengeLayer {
    pub(crate) fn takes(qname: &[u8], qtype: RecordType) -> bool {
        let label = qname.get(..LABEL.len());
        qtype == RecordType::TXT && label.is_some_and(|label| label.eq_ignore_ascii_case(LABEL))
    }

    pub(crate) fn answer(&self, req: &Message) -> Option<Message> {
        let q = req.questions.first()?;
        if !Self::takes(q.name.as_uncompressed_wire(), q.qtype) {
            return None;
        }
        let txt = PENDING
            .lock_recover()
            .get(&key(&q.name.to_string()))?
            .clone();
        let rec = Record::new(q.name.clone(), 0, RData::Txt(vec![txt.into_bytes()]));
        let mut response =
            answer_message(req.header.id, q.name.clone(), RecordType::TXT, vec![rec]);
        // A CA's resolver discards a non-authoritative answer from the delegate.
        response.header.authoritative = true;
        Some(response)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/layers/acme_challenge.rs"]
mod tests;
