use std::net::IpAddr;

use onetdns_core::{
    AccessControl, AclDecision, ClientIds, ClientInfo, DropReason, IpNet, NetIndex,
};

pub struct IpAcl {
    allow: NetIndex,
    deny: NetIndex,
    drop: NetIndex,

    allow_ids: ClientIds,
    deny_ids: ClientIds,
    default_allow: bool,
    drop_unlisted: bool,
}

impl IpAcl {
    pub fn new(allow: Vec<IpNet>, deny: Vec<IpNet>, default_allow: bool) -> Self {
        Self {
            allow: NetIndex::new(&allow),
            deny: NetIndex::new(&deny),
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

    fn contained(nets: &NetIndex, ip: IpAddr) -> bool {
        nets.contains(&ip)
    }

    /// A client ID is known only after the handshake, so its rules rule out dropping before.
    fn drops_unlisted(&self, ip: IpAddr) -> bool {
        self.drop_unlisted
            && !self.default_allow
            && self.allow_ids.is_empty()
            && self.deny_ids.is_empty()
            && !Self::contained(&self.deny, ip)
            && !Self::contained(&self.allow, ip)
    }
}

impl AccessControl for IpAcl {
    fn check(&self, client: &ClientInfo) -> AclDecision {
        let ip = client.source_ip;

        if let Some(reason) = self.drops(ip) {
            return AclDecision::Drop(reason);
        }
        if Self::contained(&self.deny, ip) || self.deny_ids.matches(client) {
            return AclDecision::Deny;
        }
        // Anyone on the network can forge a MAC address.
        let verified = client.client_id.is_some_and(|id| id.is_verified());
        if Self::contained(&self.allow, ip) || (verified && self.allow_ids.matches(client)) {
            return AclDecision::Allow;
        }
        if self.default_allow {
            AclDecision::Allow
        } else if self.drop_unlisted {
            AclDecision::Drop(DropReason::Unlisted)
        } else {
            AclDecision::Deny
        }
    }

    fn drops(&self, ip: IpAddr) -> Option<DropReason> {
        if Self::contained(&self.drop, ip) {
            Some(DropReason::DropList)
        } else if self.drops_unlisted(ip) {
            Some(DropReason::Unlisted)
        } else {
            None
        }
    }

    fn is_trivially_allow(&self) -> bool {
        self.default_allow
            && self.deny.is_empty()
            && self.deny_ids.is_empty()
            && self.drop.is_empty()
    }
}

#[cfg(test)]
#[path = "../tests/unit/acl.rs"]
mod tests;
