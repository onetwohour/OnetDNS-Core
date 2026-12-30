//! The config's TSIG keys, and finding one by name.

use std::collections::HashMap;
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_dnssec::tsig::TsigKey;
use onetdns_proto::Name;

/// Keys by canonical name. A request names its key before the signature is checked, so finding it
/// must not cost a pass over every key.
#[derive(Clone, Default)]
pub(crate) struct TsigKeys(HashMap<Vec<u8>, Arc<TsigKey>>);

impl TsigKeys {
    /// The key called `name`; names compare without case. Shared, so a request or a query in flight
    /// holds it without copying the secret.
    pub(crate) fn get(&self, name: &Name) -> Option<&Arc<TsigKey>> {
        let mut key = [0u8; 255];
        self.0.get(name.canonical_key_into(&mut key)?)
    }

    /// [`Self::get`] for a name a secondary zone, catalog or NOTIFY target writes in the config.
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
