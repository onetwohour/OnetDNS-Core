//! RFC 9463.

use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) const OPTION_V4_DNR: u8 = 162;
pub(crate) const OPTION_V6_DNR: u16 = 144;
pub(crate) const RA_ENCRYPTED_DNS: u8 = 144;

#[derive(Clone, Debug, PartialEq)]
pub struct Instance<A> {
    pub priority: u16,
    pub adn: Box<[u8]>,
    pub addrs: Vec<A>,
    pub params: Box<[u8]>,
}

fn push_len16_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    out.extend_from_slice(&u16::try_from(bytes.len()).ok()?.to_be_bytes());
    out.extend_from_slice(bytes);
    Some(())
}

impl<A> Instance<A> {
    pub fn new(
        priority: u16,
        adn: &[u8],
        addrs: Vec<A>,
        params: &[(u16, Box<[u8]>)],
    ) -> Option<Self> {
        let mut wire = Vec::new();
        for (key, value) in params {
            wire.extend_from_slice(&key.to_be_bytes());
            push_len16_prefixed(&mut wire, value)?;
        }
        Some(Self {
            priority,
            adn: Box::from(adn),
            addrs,
            params: wire.into_boxed_slice(),
        })
    }
}

impl Instance<Ipv4Addr> {
    pub fn dhcp4(&self) -> Option<Vec<u8>> {
        let adn_len = u8::try_from(self.adn.len()).ok()?;
        let addr_len = u8::try_from(self.addrs.len().checked_mul(4)?).ok()?;
        let mut data = Vec::with_capacity(4 + self.adn.len() + 4 * self.addrs.len() + 32);
        data.extend_from_slice(&self.priority.to_be_bytes());
        data.push(adn_len);
        data.extend_from_slice(&self.adn);
        data.push(addr_len);
        for addr in &self.addrs {
            data.extend_from_slice(&addr.octets());
        }
        data.extend_from_slice(&self.params);
        let mut out = Vec::with_capacity(2 + data.len());
        push_len16_prefixed(&mut out, &data)?;
        Some(out)
    }
}

impl Instance<Ipv6Addr> {
    fn addr_bytes(&self) -> Vec<u8> {
        self.addrs.iter().flat_map(|addr| addr.octets()).collect()
    }

    pub fn dhcp6(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.priority.to_be_bytes());
        push_len16_prefixed(&mut out, &self.adn)?;
        push_len16_prefixed(&mut out, &self.addr_bytes())?;
        out.extend_from_slice(&self.params);
        u16::try_from(out.len()).ok()?;
        Some(out)
    }

    pub(crate) fn ra(&self, lifetime: u32) -> Option<Vec<u8>> {
        let mut out = vec![RA_ENCRYPTED_DNS, 0];
        out.extend_from_slice(&self.priority.to_be_bytes());
        out.extend_from_slice(&lifetime.to_be_bytes());
        push_len16_prefixed(&mut out, &self.adn)?;
        push_len16_prefixed(&mut out, &self.addr_bytes())?;
        push_len16_prefixed(&mut out, &self.params)?;
        let units = out.len().div_ceil(8);
        out[1] = u8::try_from(units).ok()?;
        out.resize(units * 8, 0);
        Some(out)
    }
}

#[cfg(test)]
#[path = "../tests/unit/dnr.rs"]
mod tests;
