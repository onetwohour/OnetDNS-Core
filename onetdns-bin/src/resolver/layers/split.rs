use onetdns_config::SplitTarget;
use onetdns_proto::Name;

use super::configured_name_key;
use onetdns_proto::suffix_map::{SuffixMap, SuffixMapError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Forward,
    Recurse,
}

impl From<SplitTarget> for Route {
    fn from(target: SplitTarget) -> Self {
        match target {
            SplitTarget::Forward => Route::Forward,
            SplitTarget::Recurse => Route::Recurse,
        }
    }
}

pub struct SplitRoutes {
    default: Route,
    routes: SuffixMap<Route>,
}

impl SplitRoutes {
    pub fn new(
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
        Ok(SplitRoutes { default, routes })
    }

    pub(crate) fn route_for(&self, name: &Name) -> Route {
        self.routes
            .longest(name.as_uncompressed_wire())
            .copied()
            .unwrap_or(self.default)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/split.rs"]
mod tests;
