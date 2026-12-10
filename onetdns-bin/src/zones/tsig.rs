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
mod tests {
    use super::*;

    #[test]
    fn invalid_tsig_key_cannot_disappear_silently() {
        let mut cfg = Config::default();
        cfg.tsig_keys.push(onetdns_config::TsigKeyConfig {
            name: "bad..key".to_string(),
            secret: "AAAAAAAAAAAAAAAAAAAAAA==".to_string().into(),
        });
        assert!(keys(&cfg).is_err());
    }

    #[test]
    fn keys_are_found_by_name_without_case() {
        let mut cfg = Config::default();
        for name in ["first.key.", "second.key"] {
            cfg.tsig_keys.push(onetdns_config::TsigKeyConfig {
                name: name.to_string(),
                secret: "AAAAAAAAAAAAAAAAAAAAAA==".to_string().into(),
            });
        }
        let keys = keys(&cfg).unwrap();
        let found = |name: &str| keys.find(Some(name)).map(|key| key.name.to_ascii_lower());
        assert_eq!(found("FIRST.Key"), Some("first.key".to_string()));
        assert_eq!(found(" second.key. "), Some("second.key".to_string()));
        assert_eq!(found("third.key"), None);
        assert_eq!(keys.find(None).map(|key| key.name.clone()), None);
    }
}
