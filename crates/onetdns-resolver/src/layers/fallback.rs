use onetdns_proto::{Message, RecordType, ResponseCode};

use crate::backend::Base;
use crate::net::Cx;
use crate::outcome::ResolveOutcome;

/// Falling back on a validation failure would bypass validation.
pub struct FallbackLayer {
    fallback: Base,
}

impl FallbackLayer {
    pub fn new(fallback: impl Into<Base>) -> Self {
        FallbackLayer {
            fallback: fallback.into(),
        }
    }

    /// Response-only flags of the client's request must not reach the fallback.
    pub(crate) async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        let mut asked = req.clone();
        asked.header.response = false;
        asked.header.authoritative = false;
        asked.header.truncated = false;
        asked.header.recursion_desired = true;
        asked.header.recursion_available = false;
        asked.header.authentic_data = false;
        asked.header.rcode = ResponseCode::NoError.0;
        asked.answers.clear();
        asked.authorities.clear();
        asked
            .additionals
            .retain(|record| record.rtype == RecordType::OPT);
        let outcome = cx.resolve(&self.fallback, &asked).await;
        outcome.map_answer(|response| {
            response.header.id = req.header.id;
            response.header.opcode = req.header.opcode;
            response.header.recursion_desired = req.header.recursion_desired;
            response.questions.clone_from(&req.questions);
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/layers/fallback.rs"]
mod tests;
