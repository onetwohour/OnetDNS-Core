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
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::*;
    use std::sync::Arc;

    use onetdns_proto::{RecordType, ResponseCode};

    use crate::native::Resolver;

    #[test]
    fn stub_routes_matching_suffix() {
        let inner = Mock::new(1, ResponseCode::NoError.0);
        let stub = Mock::new(9, ResponseCode::NoError.0);
        let layer = StubLayer::new(
            inner.clone(),
            vec![(
                "corp.internal".to_string(),
                stub.clone() as Arc<dyn Resolver>,
            )],
        )
        .unwrap();

        let r1 = layer
            .resolve(&query("host.corp.internal", RecordType::A))
            .unwrap();
        assert_eq!(r1.answers[0].ttl, 9);

        let r2 = layer.resolve(&query("example.com", RecordType::A)).unwrap();
        assert_eq!(r2.answers[0].ttl, 1);
    }

    #[test]
    fn the_longest_stub_zone_wins_and_a_repeated_one_is_rejected() {
        let inner = Mock::new(1, ResponseCode::NoError.0);
        let zone = |ttl| Mock::new(ttl, ResponseCode::NoError.0) as Arc<dyn Resolver>;
        let layer = StubLayer::new(
            inner.clone(),
            vec![
                ("internal".to_string(), zone(7)),
                ("Corp.internal".to_string(), zone(9)),
            ],
        )
        .unwrap();
        let ttl = |name| layer.resolve(&query(name, RecordType::A)).unwrap().answers[0].ttl;
        assert_eq!(ttl("host.CORP.internal"), 9);
        assert_eq!(ttl("other.internal"), 7);
        assert_eq!(ttl("internal.example"), 1);

        let repeated = StubLayer::new(
            inner,
            vec![
                ("corp.internal".to_string(), zone(7)),
                ("CORP.internal.".to_string(), zone(9)),
            ],
        );
        assert_eq!(
            repeated.err().as_deref(),
            Some("Duplicate stub zone name: CORP.internal.")
        );
    }
}
