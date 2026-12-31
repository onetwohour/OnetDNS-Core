use onetdns_proto::{Message, RData, Record, RecordType};

use super::answer_message;

const LABEL: &[u8] = b"\x0f_acme-challenge";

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
        let txt = crate::tls_material::acme::dns01_txt(&q.name.to_string())?;
        let rec = Record::new(q.name.clone(), 0, RData::Txt(vec![txt.into_bytes()]));
        let mut response =
            answer_message(req.header.id, q.name.clone(), RecordType::TXT, vec![rec]);
        // A CA's resolver discards a non-authoritative answer from the delegate.
        response.header.authoritative = true;
        Some(response)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/acme_challenge.rs"]
mod tests;
