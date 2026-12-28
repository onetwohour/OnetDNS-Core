//! The address pool: what each identity association holds, leased or only offered, and the
//! addresses clients declined.

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::path::Path;
use std::time::Duration;

use onetdns_core::memory::{map_entry_bytes, Holder};
use onetdns_core::shrink_if_sparse;
use onetdns_core::{to_hex, uptime, Clocks};

use super::message::{leases_in, valid_duid, MAX_DUID_LEN};
use super::store::{
    lease_file_text, load_leases6, push_lease_line, push_removal_line, read_leases6, write_leases,
};
use super::Dhcp6Config;
use crate::dhcp::{FreeAddresses, OFFER_SECS};
use crate::lease_log::LeaseLog;

/// The most one binding or declined address holds. A binding holds the most: its slots, the key of
/// its IA, which the client chose, and the run of free addresses its address splits off.
const ENTRY_BYTES: usize = map_entry_bytes::<(Box<[u8]>, Binding)>()
    + MAX_DUID_LEN
    + size_of::<[u8; 4]>()
    + FreeAddresses::TAKEN_BYTES;

/// How many bindings and declined addresses clients may make the pool keep: DHCPv6's half of the
/// DHCP share.
fn state_cap() -> usize {
    Holder::DhcpLeases.bytes() / 2 / ENTRY_BYTES
}

/// An identity association (IA) as the key of its binding: the client's DUID, then the IAID.
pub(super) struct Ia {
    bytes: [u8; MAX_DUID_LEN + 4],
    len: usize,
}

impl Ia {
    /// `None` unless the DUID is valid.
    pub(super) fn new(duid: &[u8], iaid: [u8; 4]) -> Option<Self> {
        if !valid_duid(duid) {
            return None;
        }
        let len = duid.len() + iaid.len();
        let mut bytes = [0; MAX_DUID_LEN + 4];
        bytes[..duid.len()].copy_from_slice(duid);
        bytes[duid.len()..len].copy_from_slice(&iaid);
        Some(Self { bytes, len })
    }

    pub(super) fn key(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The DUID and the IAID of a key.
pub(super) fn split_key(key: &[u8]) -> (&[u8], [u8; 4]) {
    let (duid, iaid) = key.split_last_chunk().expect("a key ends with an IAID");
    (duid, *iaid)
}

/// The address an IA holds.
pub(super) struct Binding {
    pub(super) ip: u128,
    /// Uptime second the binding ends, so setting the wall clock neither ends nor stretches it.
    pub(super) expiry: u64,
    /// Until a Request leases the address, it is only offered.
    pub(super) leased: bool,
}

/// The uptime second a lease given at `now` ends, rounded up so the address is held for the whole
/// lifetime. An infinite lease on the wire stays a never-expiring time internally.
pub(super) fn lease_expiry(now: Duration, lease: u32) -> u64 {
    if lease == u32::MAX {
        u64::MAX
    } else {
        now.as_secs()
            .saturating_add(u64::from(now.subsec_nanos() != 0))
            .saturating_add(u64::from(lease))
    }
}

pub struct Lease6Info {
    /// Identifies the IA_NA within this client.
    pub duid: Vec<u8>,
    pub iaid: [u8; 4],
    pub ip: Ipv6Addr,
    pub expiry_unix: u64,
}

pub struct Lease6Pool {
    start: Ipv6Addr,
    end: Ipv6Addr,
    lease_secs: u32,
    server_duid: Vec<u8>,
    /// By the key of the IA. At most `cap` with `declined`: any client can add to them.
    bindings: HashMap<Box<[u8]>, Binding>,
    /// Live leases the last reconfigure removed. The next one looks at them again, so going back
    /// to the settings before, as a failed reload does, brings them back.
    set_aside: Vec<(Box<[u8]>, Binding)>,
    /// Addresses clients found in use by another device, with the uptime second each may go out
    /// again.
    declined: HashMap<u128, u64>,
    /// The addresses of the range that no binding holds and no client declined.
    free: FreeAddresses,
    /// No binding or decline expires before it.
    next_expiry: u64,
    log: Option<LeaseLog>,
    /// Whether exhaustion was already reported, so each request does not repeat the warning.
    exhausted: bool,
    /// How many bindings and declines clients may make the pool keep.
    cap: usize,
}

impl Lease6Pool {
    pub fn new(cfg: &Dhcp6Config) -> Self {
        let (bindings, log) = cfg.lease_file.clone().map(load_leases6).unzip();
        let mut pool = Self {
            start: cfg.range_start,
            end: cfg.range_end,
            lease_secs: cfg.lease_secs,
            server_duid: cfg.server_duid.clone(),
            bindings: bindings.unwrap_or_default(),
            set_aside: Vec::new(),
            declined: HashMap::new(),
            free: FreeAddresses::new(cfg.range_start.into(), cfg.range_end.into()),
            next_expiry: u64::MAX,
            log,
            exhausted: false,
            cap: state_cap(),
        };
        pool.fit(cfg);
        if let Some(save) = pool.take_save() {
            write_leases(&save);
        }
        pool
    }

    /// Keeps the leases across a service restart; a fresh table would give addresses already out to
    /// other devices. Fails, changing nothing, when the lease file moves before the lent one is
    /// read: the leases another process saved there would be lost.
    pub fn reconfigure(&mut self, cfg: &Dhcp6Config) -> Result<(), String> {
        if self.log.as_ref().map(LeaseLog::path) != cfg.lease_file.as_deref() {
            if !self.take_lease_file() {
                let path = self
                    .log
                    .as_ref()
                    .map(LeaseLog::path)
                    .unwrap_or(Path::new(""));
                return Err(format!(
                    "Could not read the saved DHCPv6 leases in {}; the lease file can move once they are read",
                    path.display()
                ));
            }
            self.log = cfg.lease_file.clone().map(LeaseLog::new);
        }
        self.server_duid.clone_from(&cfg.server_duid);
        self.fit(cfg);
        Ok(())
    }

    /// The server identifier the leases were given under, which their clients name to renew them.
    pub fn server_duid(&self) -> &[u8] {
        &self.server_duid
    }

    /// Offers go, and leases outside the range of `cfg` are set aside, since their addresses reach
    /// nowhere; leases set aside before, unless their client or address has moved on, are judged
    /// again.
    fn fit(&mut self, cfg: &Dhcp6Config) {
        self.start = cfg.range_start;
        self.end = cfg.range_end;
        self.lease_secs = cfg.lease_secs;
        self.take_back_set_aside();
        self.fit_range();
    }

    /// Lets another process serve from the lease file until [`Lease6Pool::take_lease_file`].
    pub fn lend_lease_file(&mut self) {
        if let Some(log) = self.log.as_mut() {
            log.lend();
        }
    }

    /// [`LeasePool::take_lease_file`](crate::dhcp::LeasePool::take_lease_file) for the bindings.
    #[must_use]
    pub fn take_lease_file(&mut self) -> bool {
        let Some(log) = self.log.as_mut().filter(|log| log.lent()) else {
            return true;
        };
        let path = log.path().to_path_buf();
        let read = match read_leases6(&path) {
            Ok(read) => read,
            Err(error) => {
                if log.unread() {
                    onetdns_core::warn!(event = "dhcp6.leases_reread_failed", path = %path.display(), %error, "Could not read the DHCPv6 leases another process saved; answering no client until it can");
                }
                return false;
            }
        };
        if log.take_back() {
            onetdns_core::info!(event = "dhcp6.leases_reread", path = %path.display(), "Read the saved DHCPv6 leases; answering clients again");
        }
        match read {
            Some(bindings) => {
                self.bindings = bindings;
                self.fit_range();
            }
            None => {
                onetdns_core::warn!(event = "dhcp6.leases_reread_unused", path = %path.display(), "The DHCPv6 lease file is gone; keeping the leases this process has");
            }
        }
        true
    }

    /// Puts back the leases the last check set aside, unless their IA or their address holds a
    /// live lease since. An offer does not count: the check that follows drops it.
    fn take_back_set_aside(&mut self) {
        let now = uptime().as_secs();
        let live = |binding: &Binding| binding.leased && binding.expiry > now;
        let held: HashSet<u128> = self
            .bindings
            .values()
            .filter(|binding| live(binding))
            .map(|binding| binding.ip)
            .collect();
        for (key, binding) in std::mem::take(&mut self.set_aside) {
            if !self.bindings.get(&key).is_some_and(live) && !held.contains(&binding.ip) {
                if let Some(log) = &mut self.log {
                    log.note(|text, clocks| push_lease_line(text, clocks, &key, &binding));
                }
                self.bindings.insert(key, binding);
            }
        }
    }

    /// Fits the bindings and declined addresses to the range: offers go, and live leases outside
    /// it, or on an address another binding took first, are set aside.
    fn fit_range(&mut self) {
        let now = uptime().as_secs();
        let mut free = FreeAddresses::new(self.start.into(), self.end.into());
        let mut next_expiry = u64::MAX;
        let removed: Vec<(Box<[u8]>, Binding)> = self
            .bindings
            .extract_if(|_, binding| {
                let fits = binding.leased && binding.expiry > now && free.take(binding.ip);
                if fits {
                    next_expiry = next_expiry.min(binding.expiry);
                }
                !fits
            })
            .collect();
        for (key, binding) in removed {
            // An offer was never logged.
            if !binding.leased {
                continue;
            }
            note_removal(&mut self.log, &key);
            if binding.expiry > now {
                let (duid, iaid) = split_key(&key);
                onetdns_core::warn!(event = "dhcp6.stale_lease_dropped", duid = %to_hex(duid), iaid = %to_hex(&iaid), ip = %Ipv6Addr::from(binding.ip), "Removed saved leases outside the current DHCPv6 address range");
                self.set_aside.push((key, binding));
            }
        }
        shrink_if_sparse(&mut self.bindings);
        self.declined.retain(|ip, expiry| {
            let kept = *expiry > now && free.take(*ip);
            if kept {
                next_expiry = next_expiry.min(*expiry);
            }
            kept
        });
        shrink_if_sparse(&mut self.declined);
        self.free = free;
        self.next_expiry = next_expiry;
        self.exhausted = false;
    }

    /// Drops expired bindings and declines once the earliest of them expires.
    pub(super) fn cleanup_expired(&mut self, now: u64) {
        if now < self.next_expiry {
            return;
        }
        let mut next_expiry = u64::MAX;
        self.bindings.retain(|key, binding| {
            let live = binding.expiry > now;
            if live {
                next_expiry = next_expiry.min(binding.expiry);
            } else {
                self.free.give_back(binding.ip);
                if binding.leased {
                    note_removal(&mut self.log, key);
                }
            }
            live
        });
        self.declined.retain(|ip, expiry| {
            let live = *expiry > now;
            if live {
                next_expiry = next_expiry.min(*expiry);
            } else {
                self.free.give_back(*ip);
            }
            live
        });
        self.next_expiry = next_expiry;
        shrink_if_sparse(&mut self.bindings);
        shrink_if_sparse(&mut self.declined);
    }

    /// Bindings and declined addresses, which share `cap`.
    fn entries(&self) -> usize {
        self.bindings.len() + self.declined.len()
    }

    /// Reports only when exhaustion changes; clients keep asking after failures, so reporting per
    /// request would pile up the same warning.
    fn note_availability(&mut self, available: bool) {
        match (available, self.exhausted) {
            (false, false) => {
                onetdns_core::warn!(event = "dhcp6.pool_exhausted", range_start = %self.start, range_end = %self.end, entries = self.entries(), limit = self.cap, "DHCPv6 address range is full or its state fills its share of memory; new devices cannot get an address");
            }
            (true, true) => {
                onetdns_core::info!(event = "dhcp6.pool_available", range_start = %self.start, range_end = %self.end, "DHCPv6 address range has free addresses again");
            }
            _ => {}
        }
        self.exhausted = !available;
    }

    /// The address to advertise to the IA: the one it holds, or a free one kept for it from now
    /// on. `None` at the cap or with no free address.
    pub(super) fn offer(&mut self, ia: &Ia) -> Option<u128> {
        let now = uptime().as_secs();
        self.cleanup_expired(now);
        let expiry = now.saturating_add(OFFER_SECS);
        if let Some(binding) = self.bindings.get_mut(ia.key()) {
            if !binding.leased {
                binding.expiry = expiry;
            }
            return Some(binding.ip);
        }
        let ip = if self.entries() < self.cap {
            self.free.find()
        } else {
            None
        };
        self.note_availability(ip.is_some());
        let ip = ip?;
        self.free.take(ip);
        self.bindings.insert(
            ia.key().into(),
            Binding {
                ip,
                expiry,
                leased: false,
            },
        );
        self.next_expiry = self.next_expiry.min(expiry);
        Some(ip)
    }

    /// Leases the IA the address it holds, for a full lease from now, if `may` allows it.
    pub(super) fn lease(&mut self, ia: &Ia, may: impl FnOnce(&Binding) -> bool) -> Option<u128> {
        let now = uptime();
        self.cleanup_expired(now.as_secs());
        let binding = self
            .bindings
            .get_mut(ia.key())
            .filter(|binding| may(binding))?;
        let expiry = lease_expiry(now, self.lease_secs);
        // A lifetime shorter than the one the client holds reaches it only if this reply does.
        binding.expiry = if binding.leased {
            binding.expiry.max(expiry)
        } else {
            expiry
        };
        binding.leased = true;
        self.next_expiry = self.next_expiry.min(binding.expiry);
        if let Some(log) = &mut self.log {
            log.note(|text, clocks| push_lease_line(text, clocks, ia.key(), binding));
        }
        Some(binding.ip)
    }

    /// Frees the address the IA holds, if `may` allows it.
    pub(super) fn release(&mut self, ia: &Ia, may: impl FnOnce(&Binding) -> bool) -> bool {
        let Some(ip) = self.unbind(uptime().as_secs(), ia, may) else {
            return false;
        };
        self.free.give_back(ip);
        true
    }

    /// Holds back the address the IA holds, if `may` allows it: the client found another device
    /// using it. No IA gets the address until a lease given now would end.
    pub(super) fn decline(&mut self, ia: &Ia, may: impl FnOnce(&Binding) -> bool) -> bool {
        let now = uptime();
        let Some(ip) = self.unbind(now.as_secs(), ia, may) else {
            return false;
        };
        let expiry = lease_expiry(now, self.lease_secs);
        self.declined.insert(ip, expiry);
        self.next_expiry = self.next_expiry.min(expiry);
        onetdns_core::info!(event = "dhcp6.address_declined", ip = %Ipv6Addr::from(ip), "A DHCPv6 client found its address in use by another device; holding the address back for one lease time");
        true
    }

    /// Ends the IA's binding if `may` allows it, and returns its address.
    fn unbind(&mut self, now: u64, ia: &Ia, may: impl FnOnce(&Binding) -> bool) -> Option<u128> {
        self.cleanup_expired(now);
        if !self.bindings.get(ia.key()).is_some_and(may) {
            return None;
        }
        let binding = self.bindings.remove(ia.key())?;
        shrink_if_sparse(&mut self.bindings);
        if binding.leased {
            note_removal(&mut self.log, ia.key());
        }
        Some(binding.ip)
    }

    /// Live leases by the key of their IA, without offers.
    fn leases(&self) -> impl Iterator<Item = (&[u8], &Binding)> {
        let now = uptime().as_secs();
        self.bindings
            .iter()
            .filter(move |(_, binding)| binding.leased && binding.expiry > now)
            .map(|(key, binding)| (&**key, binding))
    }

    pub(crate) fn active(&self) -> usize {
        self.leases().count()
    }

    /// Addresses held, leased or only offered.
    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        self.bindings.len()
    }

    /// For the dashboard.
    pub fn snapshot(&self) -> Vec<Lease6Info> {
        let clocks = Clocks::now();
        let mut out: Vec<Lease6Info> = self
            .leases()
            .map(|(key, binding)| {
                let (duid, iaid) = split_key(key);
                Lease6Info {
                    duid: duid.to_vec(),
                    iaid,
                    ip: Ipv6Addr::from(binding.ip),
                    expiry_unix: clocks.wall_of(binding.expiry),
                }
            })
            .collect();
        out.sort_by_key(|i| u128::from(i.ip));
        out
    }

    /// The lease file write for the changes since the last call. The caller writes it after
    /// releasing the pool lock and before answering the clients those changes are for.
    pub(crate) fn take_save(&mut self) -> Option<crate::ordered_file::StagedWrite> {
        let bindings = &self.bindings;
        self.log
            .as_mut()?
            .stage(bindings.len(), |clocks| lease_file_text(clocks, bindings))
    }

    /// DHCPv6 lifetimes count from the reply, which goes out after the lease file write: the
    /// leases in `replies` hold their addresses for a full lifetime from now.
    pub(super) fn count_from_now<'a>(&mut self, replies: impl IntoIterator<Item = &'a [u8]>) {
        let expiry = lease_expiry(uptime(), self.lease_secs);
        for (duid, leases) in replies.into_iter().filter_map(leases_in) {
            for (iaid, ip) in leases {
                let Some(ia) = Ia::new(duid, iaid) else {
                    continue;
                };
                if let Some(binding) = self.bindings.get_mut(ia.key()) {
                    if binding.leased && binding.ip == ip {
                        binding.expiry = binding.expiry.max(expiry);
                    }
                }
            }
        }
    }
}

/// For a binding that was leased; offers are not in the file.
fn note_removal(log: &mut Option<LeaseLog>, key: &[u8]) {
    if let Some(log) = log {
        log.note(|text, _| push_removal_line(text, key));
    }
}

/// [`dhcp::save_unlocked`](crate::dhcp::save_unlocked) for the bindings.
pub fn save_unlocked(pool: &std::sync::Mutex<Lease6Pool>) -> bool {
    use onetdns_core::MutexExt;
    let save = {
        let mut pool = pool.lock_recover();
        let save = pool.take_save();
        save.or_else(|| pool.log.as_ref()?.flush())
    };
    save.is_none_or(|save| write_leases(&save))
}

#[cfg(test)]
mod tests;
