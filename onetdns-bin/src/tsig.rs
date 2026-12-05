//! The config's TSIG keys, and finding one by name.

use onetdns_config::Config;
use onetdns_dnssec::tsig::TsigKey;
use onetdns_proto::Name;

pub(crate) fn keys(cfg: &Config) -> Result<Vec<TsigKey>, String> {
    let mut keys = Vec::new();
    for k in &cfg.tsig_keys {
        let key = TsigKey::from_base64(&k.name, k.secret.as_str())
            .ok_or_else(|| format!("TSIG key '{}' has an invalid name or Base64 secret", k.name))?;
        keys.push(key);
    }
    Ok(keys)
}

/// [`find_name`] for a name a secondary zone, catalog or NOTIFY target writes in the config.
pub(crate) fn find<'a>(keys: &'a [TsigKey], name: Option<&str>) -> Option<&'a TsigKey> {
    find_name(keys, &Name::from_str(name?.trim()).ok()?)
}

/// The key called `name`; names compare without case.
pub(crate) fn find_name<'a>(keys: &'a [TsigKey], name: &Name) -> Option<&'a TsigKey> {
    keys.iter().find(|key| key.name.eq_ignore_case(name))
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
}
