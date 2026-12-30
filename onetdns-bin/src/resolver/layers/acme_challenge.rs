//! Answers _acme-challenge TXT queries for ACME DNS-01 validation.

use std::sync::Arc;

use onetdns_proto::{Message, RData, Record, RecordType};

use super::{answer_message, outcome_to_option};
use crate::native::{ResolveOutcome, Resolver};

pub struct AcmeChallengeLayer {
    inner: Arc<dyn Resolver>,
}

impl AcmeChallengeLayer {
    pub fn new(inner: Arc<dyn Resolver>) -> Self {
        AcmeChallengeLayer { inner }
    }
}

impl Resolver for AcmeChallengeLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    /// Once issuance is done nothing is pending, and the query passes through.
    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if let Some(q) = req.questions.first() {
            let challenge = (q.name.labels().next())
                .is_some_and(|label| label.eq_ignore_ascii_case(b"_acme-challenge"));
            if q.qtype == RecordType::TXT && challenge {
                if let Some(txt) = crate::tls_material::acme::dns01_txt(&q.name.to_string()) {
                    let rec = Record::new(q.name.clone(), 0, RData::Txt(vec![txt.into_bytes()]));
                    let mut response =
                        answer_message(req.header.id, q.name.clone(), RecordType::TXT, vec![rec]);
                    // The CA's validating resolver discards a non-authoritative answer from the
                    // server the name is delegated to.
                    response.header.authoritative = true;
                    return ResolveOutcome::Response(response);
                }
            }
        }
        self.inner.resolve_outcome(req)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/acme_challenge.rs"]
mod tests;
