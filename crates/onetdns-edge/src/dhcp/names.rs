//! Lease host names by name and by address, for the DNS layer to answer without the pool
//! lock.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use onetdns_core::memory::map_entry_bytes;
use onetdns_core::{shrink_if_sparse, KeyCounts};

use super::Lease;

/// Longest hostname `valid_hostname` accepts.
pub const MAX_HOSTNAME: usize = 255;

/// ASCII-lowercases `name` into `buf`; None when it is longer than any stored hostname.
pub fn hostname_key<'a>(name: &[u8], buf: &'a mut [u8; MAX_HOSTNAME]) -> Option<&'a [u8]> {
    let key = buf.get_mut(..name.len())?;
    for (out, byte) in key.iter_mut().zip(name) {
        *out = byte.to_ascii_lowercase();
    }
    Some(key)
}

/// Normally one holder per name, but a loaded file, HA sync or static assignments can give
/// several clients the same name.
enum Holders<T> {
    One(T),
    Many(Vec<T>),
}

impl<T: PartialEq> Holders<T> {
    fn as_slice(&self) -> &[T] {
        match self {
            Self::One(holder) => std::slice::from_ref(holder),
            Self::Many(holders) => holders,
        }
    }

    fn with(self, holder: T) -> Self {
        match self {
            Self::One(first) if first == holder => Self::One(first),
            Self::One(first) => Self::Many(vec![first, holder]),
            Self::Many(mut all) => {
                if !all.contains(&holder) {
                    all.push(holder);
                }
                Self::Many(all)
            }
        }
    }

    /// None when nobody is left.
    fn without(self, holder: &T) -> Option<Self> {
        match self {
            Self::One(first) if first == *holder => None,
            one @ Self::One(_) => Some(one),
            Self::Many(mut all) => {
                all.retain(|held| held != holder);
                match all.len() {
                    0 => None,
                    1 => all.pop().map(Self::One),
                    _ => Some(Self::Many(all)),
                }
            }
        }
    }
}

/// Name to holders, keyed by `hostname_key`.
pub(super) struct NameMap<T>(HashMap<Box<[u8]>, Holders<T>>);

impl<T: PartialEq> NameMap<T> {
    pub(super) fn holders(&self, key: &[u8]) -> &[T] {
        self.0.get(key).map_or(&[], Holders::as_slice)
    }

    /// Whether the name had no holder before.
    pub(super) fn add(&mut self, name: &str, holder: T) -> bool {
        let mut buf = [0u8; MAX_HOSTNAME];
        let Some(key) = hostname_key(name.as_bytes(), &mut buf) else {
            return false;
        };
        match self.0.get_mut(key) {
            Some(held) => {
                *held = std::mem::replace(held, Holders::Many(Vec::new())).with(holder);
                false
            }
            None => {
                self.0.insert(Box::from(key), Holders::One(holder));
                true
            }
        }
    }

    /// Whether the name is left with no holder.
    pub(super) fn remove(&mut self, name: &str, holder: &T) -> bool {
        let mut buf = [0u8; MAX_HOSTNAME];
        let Some(key) = hostname_key(name.as_bytes(), &mut buf) else {
            return false;
        };
        let Some(held) = self.0.get_mut(key) else {
            return false;
        };
        match std::mem::replace(held, Holders::Many(Vec::new())).without(holder) {
            Some(rest) => {
                *held = rest;
                false
            }
            None => {
                self.0.remove(key);
                true
            }
        }
    }
}

impl<T> Default for NameMap<T> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

/// Lease hostnames by name and by address. Expired leases stay until the pool removes them, so
/// readers check the expiry.
pub struct LeaseNames {
    by_name: NameMap<u32>,
    /// Hostname as the client sent it, and the lease expiry.
    by_ip: HashMap<u32, (Box<str>, u64)>,
    /// Name and address keys present in the maps, readable without the lock.
    present: Arc<KeyCounts>,
}

/// Unlike a `hostname_key`, starts with a zero byte, so the two never share a key.
fn address_key(ip: u32) -> [u8; 5] {
    let [a, b, c, d] = ip.to_be_bytes();
    [0, a, b, c, d]
}

fn count_name(present: &KeyCounts, name: &str, count: fn(&KeyCounts, &[u8])) {
    let mut buf = [0u8; MAX_HOSTNAME];
    if let Some(key) = hostname_key(name.as_bytes(), &mut buf) {
        count(present, key);
    }
}

impl LeaseNames {
    /// The most one lease adds: its name as a key and as a value, and their slots.
    pub(super) const LEASE_BYTES: usize = 2 * MAX_HOSTNAME
        + map_entry_bytes::<(Box<[u8]>, Holders<u32>)>()
        + map_entry_bytes::<(u32, (Box<str>, u64))>();

    /// The lowest address whose lease holds `key` and is live at `now`, with its expiry. `key` is
    /// a `hostname_key`.
    #[inline]
    pub fn address(&self, key: &[u8], now: u64) -> Option<(Ipv4Addr, u64)> {
        self.by_name
            .holders(key)
            .iter()
            .filter_map(|ip| {
                let (_, expiry) = self.by_ip.get(ip)?;
                (*expiry > now).then_some((*ip, *expiry))
            })
            .min()
            .map(|(ip, expiry)| (Ipv4Addr::from(ip), expiry))
    }

    /// Hostname and expiry of the lease on `ip`, live or not.
    pub fn hostname(&self, ip: Ipv4Addr) -> Option<(&str, u64)> {
        self.by_ip
            .get(&u32::from(ip))
            .map(|(name, expiry)| (&**name, *expiry))
    }

    /// Whether a live lease other than the one on `own_ip` holds `key`.
    pub(super) fn held_by_other(&self, key: &[u8], own_ip: Option<u32>, now: u64) -> bool {
        self.by_name.holders(key).iter().any(|ip| {
            Some(*ip) != own_ip && self.by_ip.get(ip).is_some_and(|(_, expiry)| *expiry > now)
        })
    }

    pub(super) fn learn(&mut self, lease: &Lease) {
        if let Some(name) = &lease.hostname {
            if self.by_name.add(name, lease.ip) {
                count_name(&self.present, name, KeyCounts::add);
            }
            let held = (Box::from(name.as_str()), lease.expiry);
            if self.by_ip.insert(lease.ip, held).is_none() {
                self.present.add(&address_key(lease.ip));
            }
        }
    }

    pub(super) fn forget(&mut self, lease: &Lease) {
        if let Some(name) = &lease.hostname {
            if self.by_name.remove(name, &lease.ip) {
                count_name(&self.present, name, KeyCounts::remove);
            }
            if self.by_ip.remove(&lease.ip).is_some() {
                self.present.remove(&address_key(lease.ip));
            }
        }
    }

    pub(super) fn replace(&mut self, old: Option<&Lease>, new: &Lease) {
        if let Some(old) = old {
            if old.ip == new.ip && old.hostname == new.hostname {
                if let Some((_, expiry)) = self.by_ip.get_mut(&new.ip) {
                    *expiry = new.expiry;
                }
                return;
            }
            self.forget(old);
        }
        self.learn(new);
    }

    pub(super) fn shrink_if_sparse(&mut self) {
        shrink_if_sparse(&mut self.by_name.0);
        shrink_if_sparse(&mut self.by_ip);
    }
}

/// Shared by the pool, which writes it, and the DNS layer, which reads it without the pool lock.
#[derive(Clone)]
pub struct LeaseNameIndex {
    names: Arc<std::sync::RwLock<LeaseNames>>,
    present: Arc<KeyCounts>,
}

/// Counters for the keys; more leases than this only make lookups take the lock more often.
const LEASE_KEY_COUNTERS: usize = 1 << 14;

impl Default for LeaseNameIndex {
    fn default() -> Self {
        let present = Arc::new(KeyCounts::new(LEASE_KEY_COUNTERS));
        Self {
            names: Arc::new(std::sync::RwLock::new(LeaseNames {
                by_name: NameMap::default(),
                by_ip: HashMap::new(),
                present: Arc::clone(&present),
            })),
            present,
        }
    }
}

impl LeaseNameIndex {
    /// Every IPv4 PTR query asks this, so an address nobody leases is answered without the lock.
    pub fn may_hold_address(&self, ip: Ipv4Addr) -> bool {
        self.present.may_hold(&address_key(u32::from(ip)))
    }

    /// `key` is a `hostname_key`.
    pub fn may_hold_name(&self, key: &[u8]) -> bool {
        self.present.may_hold(key)
    }

    pub fn read(&self) -> std::sync::RwLockReadGuard<'_, LeaseNames> {
        self.names
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn write(&self) -> std::sync::RwLockWriteGuard<'_, LeaseNames> {
        self.names
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_index_counts_its_keys_so_lookups_for_others_skip_the_lock() {
        let index = LeaseNameIndex::default();
        let lease = |ip: u32, expiry: u64, name: &str| Lease {
            mac: [0; 6],
            ip,
            expiry,
            hostname: Some(name.into()),
            changed: 0,
        };
        let (tv, tv_again, other_tv) = (lease(10, 1, "TV"), lease(10, 2, "TV"), lease(11, 1, "tv"));
        index.write().learn(&tv);
        index.write().learn(&other_tv);
        assert!(index.may_hold_name(b"tv"));
        assert!(index.may_hold_address(Ipv4Addr::from(10)));
        assert_eq!(
            index.present.total(),
            3,
            "이름 하나와 주소 둘을 세야 합니다"
        );

        index.write().replace(Some(&tv), &tv_again);
        assert_eq!(
            index.present.total(),
            3,
            "만료 시각만 바뀌면 세는 수가 같아야 합니다"
        );
        index.write().forget(&tv_again);
        assert!(
            index.may_hold_name(b"tv"),
            "다른 임대가 같은 이름을 들고 있으면 이름은 남아야 합니다"
        );
        assert_eq!(index.present.total(), 2);
        index.write().replace(Some(&other_tv), &lease(11, 1, "pc"));
        assert!(index.may_hold_name(b"pc"));
        assert_eq!(index.present.total(), 2);
        index.write().forget(&lease(11, 1, "pc"));
        assert_eq!(
            index.present.total(),
            0,
            "임대가 모두 사라지면 카운터도 모두 0이어야 합니다"
        );
    }
}
