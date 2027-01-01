use onetdns_proto::{Header, Message};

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

    pub(crate) async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        let asked = Message {
            header: Header {
                id: req.header.id,
                opcode: req.header.opcode,
                recursion_desired: true,
                checking_disabled: req.header.checking_disabled,
                ..Header::default()
            },
            question: req.question.clone(),
            edns: req.edns.clone(),
            ..Message::default()
        };
        cx.resolve(&self.fallback, &asked).await
    }
}

#[cfg(test)]
#[path = "../../tests/unit/layers/fallback.rs"]
mod tests;
