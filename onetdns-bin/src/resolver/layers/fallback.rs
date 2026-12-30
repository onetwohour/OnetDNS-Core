//! Asks a fallback path again only when the primary path's transport failed.

use std::sync::Arc;

use onetdns_proto::{Message, RecordType, ResponseCode};

use super::outcome_to_option;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// Only transport failures fall back. A config or validation failure would repeat, and falling back
/// on it would bypass validation.
pub struct FallbackLayer {
    primary: Arc<dyn Resolver>,
    fallback: Arc<dyn Resolver>,
}

impl FallbackLayer {
    pub fn new(primary: Arc<dyn Resolver>, fallback: Arc<dyn Resolver>) -> Self {
        FallbackLayer { primary, fallback }
    }
}

impl Resolver for FallbackLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    /// Retries with a clean query with RD set: response-only flags and records in the client's
    /// request would otherwise reach the fallback as if this server had sent them.
    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        match self.primary.resolve_outcome(req) {
            outcome @ (ResolveOutcome::Response(_)
            | ResolveOutcome::NsRule(..)
            | ResolveOutcome::Failure(
                ResolveFailure::Permanent(_) | ResolveFailure::Busy,
            )) => outcome,
            ResolveOutcome::Failure(ResolveFailure::TransportExhausted) => {
                let mut fallback_req = req.clone();
                fallback_req.header.response = false;
                fallback_req.header.authoritative = false;
                fallback_req.header.truncated = false;
                fallback_req.header.recursion_desired = true;
                fallback_req.header.recursion_available = false;
                fallback_req.header.authentic_data = false;
                fallback_req.header.rcode = ResponseCode::NoError.0;
                fallback_req.answers.clear();
                fallback_req.authorities.clear();

                fallback_req
                    .additionals
                    .retain(|record| record.rtype == RecordType::OPT);

                self.fallback
                    .resolve_outcome(&fallback_req)
                    .map_answer(|response| {
                        response.header.id = req.header.id;
                        response.header.opcode = req.header.opcode;
                        response.header.recursion_desired = req.header.recursion_desired;
                        response.questions = req.questions.clone();
                    })
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/fallback.rs"]
mod tests;
