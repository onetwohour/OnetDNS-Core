use std::net::IpAddr;

use onetdns_core::{
    AccessControl, AclDecision, ClientIds, ClientInfo, DropReason, IpNet, NetIndex,
};

/// Drop beats deny and deny beats allow, whatever order the rules were added in. Without this,
/// adding a rule could open or weaken an existing block. Dropping unlisted requests only touches
/// requests no rule matched, so it leaves that order alone.
pub struct IpAcl {
    allow: NetIndex,
    deny: NetIndex,
    drop: NetIndex,

    allow_ids: ClientIds,
    deny_ids: ClientIds,
    default_allow: bool,
    /// Drop rather than refuse requests no rule matched. Has no effect when `default_allow` is set.
    drop_unlisted: bool,
}

impl IpAcl {
    /// `default_allow` decides whether requests that match no list are accepted; when they are not,
    /// `with_unlisted_drop` decides between refusing and dropping them.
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

    /// Decided by address only: a client ID is known only after the handshake, too late for a
    /// decision that must come before it.
    pub fn with_drop(mut self, drop: Vec<IpNet>) -> Self {
        self.drop = NetIndex::new(&drop);
        self
    }

    /// Addresses and IDs on the deny list are still refused, since that is the response the
    /// operator chose for them. Has no effect when the default is allow.
    pub fn with_unlisted_drop(mut self, on: bool) -> Self {
        self.drop_unlisted = on;
        self
    }

    /// The default in Public mode.
    pub fn allow_all() -> Self {
        Self::new(vec![], vec![], true)
    }

    fn contained(nets: &NetIndex, ip: IpAddr) -> bool {
        nets.contains(&ip)
    }

    /// With any client ID rule, clients from one address may be allowed or refused depending on
    /// their ID, so nothing can be dropped before the ID is known; dropping before the handshake
    /// would shut out clients with an allowed ID.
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
    /// Order: drop, deny, allow, default. Every deny check finishes before any allow check, or a
    /// broad allow rule would hide a narrow deny rule.
    fn check(&self, client: &ClientInfo) -> AclDecision {
        let ip = client.source_ip;

        if let Some(reason) = self.drops(ip) {
            return AclDecision::Drop(reason);
        }
        if Self::contained(&self.deny, ip) || self.deny_ids.matches(client) {
            return AclDecision::Deny;
        }
        // Any ID can refuse, but only one the transport verified can allow: anyone on the network
        // can forge a MAC address.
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

    /// Allow lists do not matter: with a default of allow, unmatched requests pass anyway. The only
    /// condition is that every blocking list is empty. Getting this wrong lets the wire fast path
    /// skip the ACL and bypass blocks.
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
