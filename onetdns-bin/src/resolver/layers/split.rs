//! Split backend: forwards or recurses by name suffix.

use std::sync::Arc;

use onetdns_proto::{Message, Name};

use super::configured_name_key;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};
use onetdns_proto::suffix_map::{SuffixMap, SuffixMapError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Forward,
    Recurse,
}

pub struct SplitResolver {
    forward: Arc<dyn Resolver>,
    /// Used when no list matches.
    recurse: Arc<dyn Resolver>,
    default: Route,
    routes: SuffixMap<Route>,
}

impl SplitResolver {
    pub fn new(
        forward: Arc<dyn Resolver>,
        recurse: Arc<dyn Resolver>,
        default: Route,
        recurse_suffixes: &[String],
        forward_suffixes: &[String],
    ) -> Result<Self, String> {
        let keys = |suffixes: &[String], list: &str| {
            let mut keys = suffixes
                .iter()
                .map(|suffix| {
                    configured_name_key(suffix)
                        .ok_or_else(|| format!("Invalid DNS name for {list} split: {suffix}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            keys.sort_unstable();
            keys.dedup();
            Ok::<_, String>(keys)
        };
        let recurse_keys = keys(recurse_suffixes, "recursive")?;
        let forward_keys = keys(forward_suffixes, "forwarding")?;
        let entries = recurse_keys
            .into_iter()
            .map(|key| (key, Route::Recurse))
            .chain(forward_keys.into_iter().map(|key| (key, Route::Forward)))
            .collect();
        // Each list is deduplicated, so a repeat is a name listed in both.
        let routes = SuffixMap::new(entries).map_err(|error| match error {
            SuffixMapError::Duplicate(_) => {
                "The same DNS name cannot be listed for both recursive and forwarding split"
                    .to_string()
            }
            SuffixMapError::TooLarge => "Too many DNS names for split".to_string(),
        })?;
        Ok(SplitResolver {
            forward,
            recurse,
            default,
            routes,
        })
    }

    fn route_for(&self, name: &Name) -> Route {
        self.routes
            .longest(name.as_uncompressed_wire())
            .copied()
            .unwrap_or(self.default)
    }
}

impl Resolver for SplitResolver {
    fn resolve(&self, req: &Message) -> Option<Message> {
        super::outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let Some(q) = req.questions.first() else {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        };
        match self.route_for(&q.name) {
            Route::Recurse => self.recurse.resolve_outcome(req),
            Route::Forward => self.forward.resolve_outcome(req),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/split.rs"]
mod tests;
