use std::sync::Arc;

use onetdns_config::Config;
use onetdns_core::NetIndex;
use onetdns_proto::Name;

use super::secondary::NotifySources;
use super::signing::ZoneSigners;
use super::tsig::{self, TsigKeys};
use super::update_policy::UpdatePolicy;
use super::zonemd::ZonemdPolicy;

#[derive(Clone, Default)]
/// One by one, a request could meet the ranges of one config and the keys of another.
pub struct AuthoritySettings {
    pub xfr_allow: NetIndex,
    pub tsig_keys: TsigKeys,
    pub xfr_tsig_required: bool,
    pub update_allow: NetIndex,
    pub update_policy: UpdatePolicy,
    pub update_tsig_required: bool,
    pub zonemd: ZonemdPolicy,
    pub notify: NotifySources,
    pub zone_signers: Arc<ZoneSigners>,
}

impl AuthoritySettings {
    pub fn new(cfg: &Config) -> Result<Self, String> {
        let zone_signers = Arc::new(ZoneSigners::load(&cfg.zones)?);
        let tsig_keys = tsig::keys(cfg)?;
        let key_name = |name: Option<&str>| tsig_keys.find(name).map(|key| key.name.clone());
        let notify = NotifySources::new(
            cfg.secondary.iter().chain(&cfg.catalog).filter_map(|zone| {
                Some((
                    Name::from_str(&zone.origin).ok()?,
                    zone.primary?,
                    key_name(zone.tsig_key.as_deref()),
                ))
            }),
            cfg.catalog.iter().filter_map(|catalog| {
                Some((catalog.primary?, key_name(catalog.tsig_key.as_deref())))
            }),
        );
        Ok(Self {
            xfr_allow: NetIndex::new(&cfg.xfr_allow),
            tsig_keys,
            xfr_tsig_required: cfg.xfr_tsig_required,
            update_allow: NetIndex::new(&cfg.update_allow),
            update_policy: UpdatePolicy::of(cfg)?,
            update_tsig_required: cfg.update_tsig_required,
            zonemd: ZonemdPolicy::of(cfg),
            notify,
            zone_signers,
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/settings.rs"]
mod tests;
