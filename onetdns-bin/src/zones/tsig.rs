use std::collections::HashMap;
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_dnssec::tsig::TsigKey;
use onetdns_proto::Name;

/// A map, as a request names its key before its signature is checked.
#[derive(Clone, Default)]
pub(crate) struct TsigKeys(HashMap<Vec<u8>, Arc<TsigKey>>);

impl TsigKeys {
    /// Shared, so holding it does not copy the secret.
    pub(crate) fn get(&self, name: &Name) -> Option<&Arc<TsigKey>> {
        let mut key = [0u8; 255];
        self.0.get(name.canonical_key_into(&mut key)?)
    }

    pub(crate) fn find(&self, name: Option<&str>) -> Option<&Arc<TsigKey>> {
        self.get(&Name::from_str(name?.trim()).ok()?)
    }
}

impl FromIterator<TsigKey> for TsigKeys {
    fn from_iter<I: IntoIterator<Item = TsigKey>>(keys: I) -> Self {
        Self(
            keys.into_iter()
                .map(|key| (key.name.canonical_key(), Arc::new(key)))
                .collect(),
        )
    }
}

pub(crate) fn keys(cfg: &Config) -> Result<TsigKeys, String> {
    cfg.tsig_keys
        .iter()
        .map(|k| {
            TsigKey::from_base64(&k.name, k.secret.as_str()).ok_or_else(|| {
                format!("TSIG key '{}' has an invalid name or Base64 secret", k.name)
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "../../tests/unit/zones/tsig.rs"]
mod tests;
