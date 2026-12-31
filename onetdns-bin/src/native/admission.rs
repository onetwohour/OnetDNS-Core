use std::sync::Arc;

use onetdns_config::{AclUnlisted, Config};
use onetdns_core::RateLimiter;
use onetdns_security::{IpAcl, KeyedRateLimiter, SubnetRateLimiter};

use crate::config::keys::ApplyGroup;

#[derive(Clone, Default)]
pub struct Admission {
    pub acl: Arc<IpAcl>,
    pub limiters: Vec<Arc<dyn RateLimiter>>,
}

impl Admission {
    pub(crate) fn new(cfg: &Config) -> Self {
        Self {
            acl: access_control(cfg),
            limiters: rate_limiters(cfg),
        }
    }

    pub(crate) fn changed(&self, cfg: &Config, groups: &[ApplyGroup]) -> Self {
        Self {
            acl: if groups.contains(&ApplyGroup::Acl) {
                access_control(cfg)
            } else {
                self.acl.clone()
            },
            limiters: if groups.contains(&ApplyGroup::RateLimit) {
                rate_limiters(cfg)
            } else {
                self.limiters.clone()
            },
        }
    }
}

fn access_control(cfg: &Config) -> Arc<IpAcl> {
    let (allow, deny) = (cfg.acl_allow.clone(), cfg.acl_deny.clone());
    let acl = IpAcl::new(allow, deny, cfg.acl_default_allow())
        .with_ids(cfg.acl_allow_ids.clone(), cfg.acl_deny_ids.clone())
        .with_drop(cfg.acl_drop.clone())
        .with_unlisted_drop(cfg.acl_unlisted == AclUnlisted::Drop);
    Arc::new(acl)
}

fn rate_limiters(cfg: &Config) -> Vec<Arc<dyn RateLimiter>> {
    let mut limiters: Vec<Arc<dyn RateLimiter>> = Vec::new();
    let exempt = || cfg.rate_limit_allow.clone();
    let subnets = SubnetRateLimiter::new(cfg.subnet_rrl_per_sec, cfg.subnet_rrl_burst, 24, 56);
    if let Some(subnets) = subnets {
        limiters.push(Arc::new(subnets.with_allow(exempt())));
    }
    if let Some(clients) = KeyedRateLimiter::new(cfg.rate_limit_per_sec, cfg.rate_limit_burst) {
        limiters.push(Arc::new(clients.with_allow(exempt())));
    }
    limiters
}

#[cfg(test)]
#[path = "../../tests/unit/native/admission.rs"]
mod tests;
