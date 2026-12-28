//! Management API: DHCP leases and static reservations.

use super::*;
use crate::edge::{
    apply_lease_sync, apply_static_add, apply_static_remove, leases_json, static_reservations_json,
};
use onetdns_control::ChangeError;
use onetdns_edge::dhcp::LeasePool;

impl ControlDeps {
    pub(super) fn dhcp_leases(&self) -> String {
        let v4 = self.dhcp_slot.lock_recover().clone();
        let v6 = self.dhcp6_slot.lock_recover().clone();
        leases_json(v4.as_ref(), v6.as_ref(), &self.vendor_db.load())
    }

    fn dhcp_pool(&self) -> Result<Arc<Mutex<LeasePool>>, String> {
        let pool = self.dhcp_slot.lock_recover().clone();
        pool.ok_or_else(|| "DHCPv4 is not configured".to_string())
    }

    pub(super) fn dhcp_lease_put(&self, body: &str) -> Result<String, ChangeError> {
        apply_lease_sync(&self.dhcp_pool()?, body)
    }

    pub(super) fn dhcp_static_list(&self) -> String {
        let pool = self.dhcp_slot.lock_recover().clone();
        static_reservations_json(pool.as_ref())
    }

    pub(super) fn dhcp_static_add(&self, body: &str) -> Result<String, ChangeError> {
        apply_static_add(&self.dhcp_pool()?, body)
    }

    pub(super) fn dhcp_static_remove(&self, identity: &str) -> Result<String, ChangeError> {
        apply_static_remove(&self.dhcp_pool()?, identity)
    }
}
