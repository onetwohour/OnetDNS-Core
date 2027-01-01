use std::net::IpAddr;
use std::sync::atomic::AtomicU64;

use onetdns_core::log::sampled;
use onetdns_proto::{Message, EDNS_CLIENT_SUBNET};

pub struct EcsLayer {
    subnet: Option<Vec<u8>>,
}

impl EcsLayer {
    pub fn new(custom_ip: IpAddr) -> Self {
        let (family, addr, prefix): (u16, Vec<u8>, u8) = match custom_ip {
            IpAddr::V4(v4) => (1, v4.octets().to_vec(), 24),
            IpAddr::V6(v6) => (2, v6.octets().to_vec(), 56),
        };
        let mut data = family.to_be_bytes().to_vec();
        data.extend_from_slice(&[prefix, 0]);
        data.extend_from_slice(&addr[..usize::from(prefix).div_ceil(8)]);
        EcsLayer { subnet: Some(data) }
    }

    pub fn strip() -> Self {
        EcsLayer { subnet: None }
    }

    /// None when the client's own options leave the subnet no room.
    pub(crate) fn with_subnet(&self, req: &Message) -> Option<Message> {
        static NO_ROOM: AtomicU64 = AtomicU64::new(0);
        let mut marked = req.clone();
        let Some(subnet) = &self.subnet else {
            if let Some(edns) = &mut marked.edns {
                edns.options.retain(|code| code != EDNS_CLIENT_SUBNET);
            }
            return Some(marked);
        };
        let edns = marked.edns.get_or_insert_default();
        if edns.options.set(EDNS_CLIENT_SUBNET, subnet) {
            return Some(marked);
        }
        if let Some(count) = sampled(&NO_ROOM) {
            onetdns_core::error!(
                event = "ecs.no_room",
                count = count,
                "The query's EDNS options leave no room for the client subnet; failing the query"
            );
        }
        None
    }
}

#[cfg(test)]
#[path = "../../tests/unit/layers/ecs.rs"]
mod tests;
