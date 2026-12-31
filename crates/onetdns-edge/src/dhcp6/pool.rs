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

/// A binding holds the most of the two.
const ENTRY_BYTES: usize = map_entry_bytes::<(Box<[u8]>, Binding)>()
    + MAX_DUID_LEN
    + size_of::<[u8; 4]>()
    + FreeAddresses::TAKEN_BYTES;

fn state_cap() -> usize {
    Holder::DhcpLeases.bytes() / 2 / ENTRY_BYTES
}

pub(super) struct Ia {
    bytes: [u8; MAX_DUID_LEN + 4],
    len: usize,
}

impl Ia {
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

pub(super) fn split_key(key: &[u8]) -> (&[u8], [u8; 4]) {
    let (duid, iaid) = key.split_last_chunk().expect("a key ends with an IAID");
    (duid, *iaid)
}

pub(super) struct Binding {
    pub(super) ip: u128,
    /// Uptime second, so setting the wall clock neither ends nor stretches a lease.
    pub(super) expiry: u64,
    pub(super) leased: bool,
}

/// Rounded up, so the address is held for the whole lifetime; infinite stays infinite.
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
    bindings: HashMap<Box<[u8]>, Binding>,
    /// Kept so that a failed reload can bring them back.
    set_aside: Vec<(Box<[u8]>, Binding)>,
    /// With the uptime second each may go out again.
    declined: HashMap<u128, u64>,
    free: FreeAddresses,
    next_expiry: u64,
    log: Option<LeaseLog>,
    exhausted: bool,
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

    /// Another process may have saved leases to a lent file, so it is read before it moves.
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

    pub fn server_duid(&self) -> &[u8] {
        &self.server_duid
    }

    fn fit(&mut self, cfg: &Dhcp6Config) {
        self.start = cfg.range_start;
        self.end = cfg.range_end;
        self.lease_secs = cfg.lease_secs;
        self.take_back_set_aside();
        self.fit_range();
    }

    pub fn lend_lease_file(&mut self) {
        if let Some(log) = self.log.as_mut() {
            log.lend();
        }
    }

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

    fn entries(&self) -> usize {
        self.bindings.len() + self.declined.len()
    }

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

    pub(super) fn release(&mut self, ia: &Ia, may: impl FnOnce(&Binding) -> bool) -> bool {
        let Some(ip) = self.unbind(uptime().as_secs(), ia, may) else {
            return false;
        };
        self.free.give_back(ip);
        true
    }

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

    pub(crate) fn take_save(&mut self) -> Option<crate::ordered_file::StagedWrite> {
        let bindings = &self.bindings;
        self.log
            .as_mut()?
            .stage(bindings.len(), |clocks| lease_file_text(clocks, bindings))
    }

    /// Lifetimes count from the reply, which goes out after the lease file write.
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

fn note_removal(log: &mut Option<LeaseLog>, key: &[u8]) {
    if let Some(log) = log {
        log.note(|text, _| push_removal_line(text, key));
    }
}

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
#[path = "../../tests/unit/dhcp6/pool.rs"]
mod tests;
