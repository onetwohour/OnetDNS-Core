use super::*;
use crate::edge::{
    apply_lease_sync, apply_static_add, apply_static_remove, write_leases,
    write_static_reservations,
};
use onetdns_control::controls::Dhcp;
use onetdns_control::ChangeError;
use onetdns_edge::dhcp::LeasePool;

impl ControlDeps {
    fn dhcp_pool(&self) -> Result<Arc<Mutex<LeasePool>>, String> {
        let pool = self.dhcp_slot.lock_recover().clone();
        pool.ok_or_else(|| "DHCPv4 is not configured".to_string())
    }
}

impl Dhcp for ControlDeps {
    fn dhcp_leases(&self, out: &mut dyn Write) -> fmt::Result {
        let v4 = self.dhcp_slot.lock_recover().clone();
        let v6 = self.dhcp6_slot.lock_recover().clone();
        write_leases(v4.as_ref(), v6.as_ref(), &self.vendor_db.load(), out)
    }

    fn dhcp_lease_put(&self, body: &str) -> Result<String, ChangeError> {
        apply_lease_sync(&self.dhcp_pool()?, body)
    }

    fn dhcp_static_list(&self, out: &mut dyn Write) -> fmt::Result {
        let pool = self.dhcp_slot.lock_recover().clone();
        write_static_reservations(pool.as_ref(), out)
    }

    fn dhcp_static_add(&self, body: &str) -> Result<String, ChangeError> {
        apply_static_add(&self.dhcp_pool()?, body)
    }

    fn dhcp_static_remove(&self, identity: &str) -> Result<String, ChangeError> {
        apply_static_remove(&self.dhcp_pool()?, identity)
    }
}
