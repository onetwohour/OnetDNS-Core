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
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::{query, Mock};

    #[test]
    fn a_pending_challenge_is_answered_with_authority() {
        let name = "_acme-challenge.layer-test.example";
        crate::tls_material::acme::set_dns01(name, "proof");
        let layer = AcmeChallengeLayer::new(Mock::new(1, 0));
        let response = layer.resolve(&query(name, RecordType::TXT)).unwrap();
        crate::tls_material::acme::clear_dns01(name);

        assert!(response.header.authoritative);
        assert_eq!(
            response.answers[0].rdata,
            RData::Txt(vec![b"proof".to_vec()])
        );
        let passed = layer.resolve(&query(name, RecordType::TXT)).unwrap();
        assert!(
            !passed.header.authoritative,
            "nothing pending reaches the inner resolver"
        );
    }

    #[test]
    /// The CA may ask in any case.
    fn the_challenge_label_is_matched_in_any_case() {
        let name = "_acme-challenge.case-test.example";
        crate::tls_material::acme::set_dns01(name, "proof");
        let layer = AcmeChallengeLayer::new(Mock::new(1, 0));
        let query = query("_ACME-Challenge.Case-Test.Example", RecordType::TXT);
        let response = layer.resolve(&query).unwrap();
        crate::tls_material::acme::clear_dns01(name);

        assert!(
            response.header.authoritative,
            "대소문자가 다른 질의에도 답해야 합니다"
        );
    }
}
