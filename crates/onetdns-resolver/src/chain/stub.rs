use std::sync::Arc;

use onetdns_config::configured_name_key;
use onetdns_proto::suffix_map::{SuffixMap, SuffixMapError};
use onetdns_proto::Message;

use super::Cached;

pub struct StubLayer {
    stubs: SuffixMap<Arc<Cached>>,
}

impl StubLayer {
    pub fn new(stubs: Vec<(String, Cached)>) -> Result<Self, String> {
        let mut names = Vec::with_capacity(stubs.len());
        let mut entries = Vec::with_capacity(stubs.len());
        for (suffix, backend) in stubs {
            let key = configured_name_key(&suffix)
                .ok_or_else(|| format!("Invalid stub zone name: {suffix}"))?;
            entries.push((key, Arc::new(backend)));
            names.push(suffix);
        }
        let stubs = SuffixMap::new(entries).map_err(|error| match error {
            SuffixMapError::Duplicate(index) => {
                format!("Duplicate stub zone name: {}", names[index])
            }
            SuffixMapError::TooLarge => "Too many stub zone names".to_string(),
        })?;
        Ok(StubLayer { stubs })
    }

    /// The longest suffix wins.
    pub(crate) fn zone_of(&self, req: &Message) -> Option<&Arc<Cached>> {
        let name = &req.question.as_ref()?.name;
        self.stubs.longest(name.as_uncompressed_wire())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/chain/stub.rs"]
mod tests;
