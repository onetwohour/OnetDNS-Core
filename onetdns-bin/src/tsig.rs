//! The config's TSIG keys, found by the name a secondary zone, catalog or NOTIFY target gives.

use onetdns_config::Config;
use onetdns_dnssec::tsig::TsigKey;

pub(crate) fn keys(cfg: &Config) -> Result<Vec<TsigKey>, String> {
    let mut keys = Vec::new();
    for k in &cfg.tsig_keys {
        let key = TsigKey::from_base64(&k.name, k.secret.as_str())
            .ok_or_else(|| format!("TSIG key '{}' has an invalid name or Base64 secret", k.name))?;
        keys.push(key);
    }
    Ok(keys)
}

pub(crate) fn find<'a>(keys: &'a [TsigKey], name: Option<&str>) -> Option<&'a TsigKey> {
    let name = onetdns_proto::Name::from_str(name?.trim()).ok()?;
    keys.iter().find(|key| key.name.eq_ignore_case(&name))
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
