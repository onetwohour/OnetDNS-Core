use std::net::IpAddr;

use onetdns_core::{AclDecision, ClientIds, ClientInfo, DropReason, IpNet, NetIndex};

#[derive(Default)]
pub struct IpAcl {
    listed: NetIndex,
    first_denied: usize,
    drop: NetIndex,

    allow_ids: ClientIds,
    deny_ids: ClientIds,
    default_allow: bool,
    drop_unlisted: bool,
}

impl IpAcl {
    pub fn new(allow: Vec<IpNet>, deny: Vec<IpNet>, default_allow: bool) -> Self {
        let first_denied = allow.len();
        let denied_stays = |wider, narrower| wider < first_denied || narrower >= first_denied;
        Self {
            listed: NetIndex::ranked(allow.iter().chain(&deny).zip(0..), denied_stays),
            first_denied,
            drop: NetIndex::default(),
            allow_ids: ClientIds::default(),
            deny_ids: ClientIds::default(),
            default_allow,
            drop_unlisted: false,
        }
    }

    pub fn with_ids(mut self, allow_ids: Vec<String>, deny_ids: Vec<String>) -> Self {
        self.allow_ids = allow_ids.into_iter().collect();
        self.deny_ids = deny_ids.into_iter().collect();
        self
    }

    pub fn with_drop(mut self, drop: Vec<IpNet>) -> Self {
        self.drop = NetIndex::new(&drop);
        self
    }

    pub fn with_unlisted_drop(mut self, on: bool) -> Self {
        self.drop_unlisted = on;
        self
    }

    pub fn allow_all() -> Self {
        Self::new(vec![], vec![], true)
    }

    fn listed(&self, ip: IpAddr) -> Option<AclDecision> {
        let denied = self.listed.find(&ip)? >= self.first_denied;
        Some(if denied {
            AclDecision::Deny
        } else {
            AclDecision::Allow
        })
    }

    pub fn check(&self, client: &ClientInfo) -> AclDecision {
        if self.drop.contains(&client.source_ip) {
            return AclDecision::Drop(DropReason::DropList);
        }
        let listed = self.listed(client.source_ip);
        if listed == Some(AclDecision::Deny) || self.deny_ids.matches(client) {
            return AclDecision::Deny;
        }
        // Anyone on the network can forge a MAC address.
        let verified = client.client_id.is_some_and(|id| id.is_verified());
        if listed.is_some() || self.default_allow || verified && self.allow_ids.matches(client) {
            AclDecision::Allow
        } else if self.drop_unlisted {
            AclDecision::Drop(DropReason::Unlisted)
        } else {
            AclDecision::Deny
        }
    }

    /// Transports ask before reading a query; `check` must then agree.
    pub fn drops(&self, ip: IpAddr) -> Option<DropReason> {
        if self.drop.contains(&ip) {
            return Some(DropReason::DropList);
        }
        // A client ID is known only after the handshake.
        let by_address = self.allow_ids.is_empty() && self.deny_ids.is_empty();
        let unlisted = self.drop_unlisted && !self.default_allow && by_address;
        (unlisted && self.listed(ip).is_none()).then_some(DropReason::Unlisted)
    }
}

#[cfg(test)]
#[path = "../tests/unit/acl.rs"]
mod tests;
