use std::net::{Ipv4Addr, Ipv6Addr};

use onetdns_core::{ClientIds, ClientInfo, IpNet, NetIndex};

use super::GatePresence;

#[derive(Clone, Default)]
pub struct NativeView {
    pub nets: Vec<IpNet>,
    pub ids: ClientIds,

    pub local_a: Vec<(Vec<u8>, Ipv4Addr)>,
    pub local_aaaa: Vec<(Vec<u8>, Ipv6Addr)>,
}

/// Indexed by name, so a query never scans the views.
#[derive(Default)]
pub struct Views {
    serves: Box<[(NetIndex, ClientIds)]>,
    a: Names<Ipv4Addr>,
    aaaa: Names<Ipv6Addr>,
}

impl Views {
    pub fn new(views: Vec<NativeView>) -> Self {
        let mut serves = Vec::with_capacity(views.len());
        let mut a = Vec::new();
        let mut aaaa = Vec::new();
        for (at, view) in views.into_iter().enumerate() {
            serves.push((NetIndex::new(&view.nets), view.ids));
            a.extend(
                view.local_a
                    .into_iter()
                    .map(|(name, ip)| (name.into(), at, ip)),
            );
            aaaa.extend(
                view.local_aaaa
                    .into_iter()
                    .map(|(name, ip)| (name.into(), at, ip)),
            );
        }
        Self {
            serves: serves.into_boxed_slice(),
            a: Names::new(a),
            aaaa: Names::new(aaaa),
        }
    }

    /// `key` is the query name's canonical key.
    pub fn a(&self, key: &[u8], client: &ClientInfo) -> Option<Ipv4Addr> {
        self.a.find(key, |view| self.serves(view, client))
    }

    pub fn aaaa(&self, key: &[u8], client: &ClientInfo) -> Option<Ipv6Addr> {
        self.aaaa.find(key, |view| self.serves(view, client))
    }

    fn serves(&self, view: usize, client: &ClientInfo) -> bool {
        let (nets, ids) = &self.serves[view];
        nets.contains(&client.source_ip) || ids.matches(client)
    }
}

impl GatePresence for Views {
    fn gate_present(&self) -> bool {
        !(self.a.is_empty() && self.aaaa.is_empty())
    }
}

/// Sorted by name, then by view in configured order.
struct Names<T>(Box<[(Box<[u8]>, usize, T)]>);

impl<T> Default for Names<T> {
    fn default() -> Self {
        Self(Box::default())
    }
}

impl<T: Copy> Names<T> {
    fn new(mut entries: Vec<(Box<[u8]>, usize, T)>) -> Self {
        entries.sort_by(|x, y| (&x.0, x.1).cmp(&(&y.0, y.1)));
        Self(entries.into_boxed_slice())
    }

    fn find(&self, key: &[u8], serves: impl Fn(usize) -> bool) -> Option<T> {
        let start = self.0.partition_point(|(name, ..)| &**name < key);
        self.0[start..]
            .iter()
            .take_while(|(name, ..)| &**name == key)
            .find(|(_, view, _)| serves(*view))
            .map(|&(_, _, address)| address)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/views.rs"]
mod tests;
