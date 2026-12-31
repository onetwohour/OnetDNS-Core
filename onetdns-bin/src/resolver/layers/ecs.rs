use std::net::IpAddr;

use onetdns_proto::{Edns, Message, RecordType};

/// Answers then depend on the subnet, so this closes the UDP fast path.
pub struct EcsLayer {
    option: Option<(u16, Vec<u8>)>,
}

impl EcsLayer {
    pub fn new(custom_ip: IpAddr) -> Self {
        let (family, addr, prefix): (u16, Vec<u8>, u8) = match custom_ip {
            IpAddr::V4(v4) => (1, v4.octets().to_vec(), 24),
            IpAddr::V6(v6) => (2, v6.octets().to_vec(), 56),
        };
        let nbytes = (prefix as usize).div_ceil(8);
        let mut data = Vec::new();
        data.extend_from_slice(&family.to_be_bytes());
        data.push(prefix);
        data.push(0);
        data.extend_from_slice(&addr[..nbytes.min(addr.len())]);
        EcsLayer {
            option: Some((8, data)),
        }
    }

    pub fn strip() -> Self {
        EcsLayer { option: None }
    }
}

/// The client sees only SERVFAIL. Logged at powers of two.
fn ecs_encode_failed(error: &impl std::fmt::Display) {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::error!(event = "ecs.edns_encode_failed", count = count, %error, "Could not build the EDNS record carrying the client subnet; failing the query");
    }
}

impl EcsLayer {
    pub(crate) fn with_subnet(&self, req: &Message) -> Option<Message> {
        let mut r = req.clone();
        let opt_index = r
            .additionals
            .iter()
            .position(|record| record.rtype == RecordType::OPT);
        if opt_index.is_none() && self.option.is_none() {
            return Some(r);
        }
        let mut edns = opt_index
            .and_then(|index| Edns::from_record(&r.additionals[index]))
            .unwrap_or_default();
        edns.options.retain(|(code, _)| *code != 8);
        if let Some(option) = &self.option {
            edns.options.push(option.clone());
        }
        let record = edns
            .try_to_record()
            .map_err(|error| ecs_encode_failed(&error))
            .ok()?;
        match opt_index {
            Some(index) => r.additionals[index] = record,
            None => r.additionals.push(record),
        }
        Some(r)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/ecs.rs"]
mod tests;
