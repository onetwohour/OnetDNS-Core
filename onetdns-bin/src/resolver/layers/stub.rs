//! Sends names under configured suffixes to their own upstreams.

use std::sync::Arc;

use onetdns_proto::{Message, Name};

use super::{configured_name_key, outcome_to_option};
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};
use onetdns_proto::suffix_map::{SuffixMap, SuffixMapError};

pub struct StubLayer {
    inner: Arc<dyn Resolver>,
    stubs: SuffixMap<Arc<dyn Resolver>>,
}

impl StubLayer {
    /// Fails on an invalid or duplicate suffix.
    pub fn new(
        inner: Arc<dyn Resolver>,
        stubs: Vec<(String, Arc<dyn Resolver>)>,
    ) -> Result<Self, String> {
        let mut names = Vec::with_capacity(stubs.len());
        let mut entries = Vec::with_capacity(stubs.len());
        for (suffix, backend) in stubs {
            let key = configured_name_key(&suffix)
                .ok_or_else(|| format!("Invalid stub zone name: {suffix}"))?;
            entries.push((key, backend));
            names.push(suffix);
        }
        let stubs = SuffixMap::new(entries).map_err(|error| match error {
            SuffixMapError::Duplicate(index) => {
                format!("Duplicate stub zone name: {}", names[index])
            }
            SuffixMapError::TooLarge => "Too many stub zone names".to_string(),
        })?;
        Ok(StubLayer { inner, stubs })
    }

    /// The longest suffix wins.
    fn match_stub(&self, name: &Name) -> Option<&Arc<dyn Resolver>> {
        self.stubs.longest(name.as_uncompressed_wire())
    }
}

impl Resolver for StubLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let Some(q) = req.questions.first() else {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        };
        match self.match_stub(&q.name) {
            Some(b) => b.resolve_outcome(req),
            None => self.inner.resolve_outcome(req),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/stub.rs"]
mod tests;
