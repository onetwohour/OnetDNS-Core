use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;

use onetdns_core::memory::{map_entry_bytes, Holder};
use onetdns_core::{shrink_if_sparse, unix_now_ms, uptime, Clocks, SnapshotCell};

use super::addresses::AddressUse;
use super::departed::Departed;
use super::ended::{ended_file, write_ended, End, Ended};
use super::holders::LeaseHolders;
use super::message::{valid_host_label, valid_hostname, ClientIdentity};
use super::names::{hostname_key, LeaseNameIndex, LeaseNames, NameMap, MAX_HOSTNAME};
use super::store::{
    lease_file_text, load_leases, push_lease_line, push_removal_line, read_edited_reservations,
    read_leases, read_reservations, read_saved_reservations, reservation_file_text, write_leases,
    Assignments, ReservationSave,
};
use super::{DhcpConfig, Lease};
use crate::lease_log::LeaseLog;
use crate::ordered_file::{OrderedFile, StagedWrite};

mod sync;
pub use sync::{Binding, Held};

/// An infinite lease on the wire stays infinite here.
fn lease_expiry(now: u64, lease: u32) -> u64 {
    if lease == u32::MAX {
        u64::MAX
    } else {
        now.saturating_add(u64::from(lease))
    }
}

/// RFC 2131 has a client request what it was offered for this long before starting over.
pub(crate) const OFFER_SECS: u64 = 60;

fn range_len(cfg: &DhcpConfig) -> usize {
    usize::try_from(u32::from(cfg.range_end).saturating_sub(u32::from(cfg.range_start)))
        .unwrap_or(usize::MAX)
        .saturating_add(1)
}

/// A lease holds the most of the three.
const ENTRY_BYTES: usize = map_entry_bytes::<(ClientIdentity, Lease)>()
    + ClientIdentity::MAX_HEAP
    + MAX_HOSTNAME
    + LeaseNames::LEASE_BYTES
    + LeaseHolders::LEASE_BYTES
    + AddressUse::ADDRESS_BYTES
    + size_of::<LeaseInfo>();

fn dynamic_cap() -> usize {
    Holder::DhcpLeases.bytes() / 2 / ENTRY_BYTES
}

pub fn save_unlocked(pool: &std::sync::Mutex<LeasePool>) -> bool {
    use onetdns_core::MutexExt;
    let save = {
        let mut pool = pool.lock_recover();
        let mut save = pool.take_save();
        if save.leases.is_none() {
            save.leases = pool.leases.log.as_ref().and_then(LeaseLog::flush);
        }
        save
    };
    save.write()
}

pub(crate) struct Save {
    pub(super) leases: Option<StagedWrite>,
    ended: Option<StagedWrite>,
}

impl Save {
    /// A failed write of the ended leases holds no answer back.
    fn write(self) -> bool {
        let saved = self.leases.is_none_or(|save| write_leases(&save));
        if let Some(save) = self.ended {
            write_ended(&save);
        }
        saved
    }
}

struct Leases {
    map: HashMap<ClientIdentity, Lease>,
    names: LeaseNameIndex,
    holders: Arc<SnapshotCell<LeaseHolders>>,
    moved: bool,
    departed: Departed,
    ended: Ended,
    log: Option<LeaseLog>,
}

impl std::ops::Deref for Leases {
    type Target = HashMap<ClientIdentity, Lease>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl Leases {
    fn new(
        map: HashMap<ClientIdentity, Lease>,
        departed: usize,
        log: Option<LeaseLog>,
        ended: Ended,
    ) -> Self {
        let names = LeaseNameIndex::default();
        {
            let mut index = names.write();
            for lease in map.values() {
                index.learn(lease);
            }
        }
        let holders = Arc::new(SnapshotCell::from_pointee(LeaseHolders::of(map.values())));
        let mut leases = Self {
            map,
            names,
            holders,
            moved: false,
            departed: Departed::new(departed),
            ended,
            log,
        };
        leases.settle_records();
        leases
    }

    fn settle_records(&mut self) {
        for identity in self.ended.settle(&self.map) {
            self.remove(&identity);
        }
    }

    fn insert(&mut self, identity: ClientIdentity, lease: Lease) -> Option<Lease> {
        if let Some(log) = &mut self.log {
            log.note(|text, clocks| push_lease_line(text, clocks, &identity, &lease));
        }
        self.ended.forget(&identity);
        let old = self.map.get(&identity);
        self.moved |= old.is_none_or(|old| (old.ip, old.mac) != (lease.ip, lease.mac));
        if let Some(old) = old.filter(|old| old.mac != lease.mac) {
            self.departed.note(old, uptime().as_secs());
        }
        self.departed.returned(lease.mac);
        self.names.write().replace(old, &lease);
        self.map.insert(identity, lease)
    }

    fn remove(&mut self, identity: &ClientIdentity) -> Option<Lease> {
        let lease = self.map.remove(identity)?;
        if let Some(log) = &mut self.log {
            log.note(|text, _| push_removal_line(text, identity));
        }
        self.names.write().forget(&lease);
        self.departed.note(&lease, uptime().as_secs());
        self.moved = true;
        Some(lease)
    }

    fn end(&mut self, identity: &ClientIdentity, end: End) -> Option<Lease> {
        let lease = self.remove(identity)?;
        self.ended.note(identity.clone(), end);
        Some(lease)
    }

    fn fit(&mut self, room: usize) {
        self.ended.fit(room);
        self.departed.fit(room.saturating_sub(self.ended.len()));
    }

    fn retain(
        &mut self,
        mut keep: impl FnMut(&ClientIdentity, &Lease) -> bool,
    ) -> Vec<(ClientIdentity, Lease)> {
        let removed: Vec<(ClientIdentity, Lease)> = self
            .map
            .extract_if(|identity, lease| !keep(identity, lease))
            .collect();
        self.moved |= !removed.is_empty();
        if let Some(log) = &mut self.log {
            for (identity, _) in &removed {
                log.note(|text, _| push_removal_line(text, identity));
            }
        }
        if removed.iter().any(|(_, lease)| lease.hostname.is_some()) {
            let mut names = self.names.write();
            for (_, lease) in &removed {
                names.forget(lease);
            }
            drop(names);
            let now = uptime().as_secs();
            for (_, lease) in &removed {
                self.departed.note(lease, now);
            }
        }
        removed
    }

    fn take(&mut self, map: HashMap<ClientIdentity, Lease>) {
        let old = std::mem::replace(&mut self.map, map);
        let mut names = self.names.write();
        for lease in old.values() {
            names.forget(lease);
        }
        for lease in self.map.values() {
            names.learn(lease);
        }
        drop(names);
        self.moved = true;
    }

    fn publish_holders(&mut self) {
        if std::mem::take(&mut self.moved) {
            let holders = LeaseHolders::of(self.map.values());
            self.holders.store(Arc::new(holders));
        }
    }

    fn shrink_if_sparse(&mut self) {
        shrink_if_sparse(&mut self.map);
        self.names.write().shrink_if_sparse();
        self.departed.shrink_if_sparse();
        self.ended.shrink_if_sparse();
    }
}

pub struct LeaseInfo<'a> {
    pub identity: &'a ClientIdentity,
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub expiry_unix: u64,
    pub hostname: Option<&'a str>,
}

pub struct ReservationInfo<'a> {
    pub identity: &'a ClientIdentity,
    pub ip: Ipv4Addr,
    pub hostname: Option<&'a str>,
}

pub struct LeasePool {
    start: u32,
    end: u32,
    lease_secs: u32,
    leases: Leases,
    /// Kept so that a failed reload can bring them back.
    set_aside: Vec<(ClientIdentity, Lease)>,

    /// Address, transaction ID and expiry.
    offers: HashMap<ClientIdentity, (u32, u32, u64)>,

    declined: HashMap<u32, u64>,

    reservations: HashMap<ClientIdentity, (u32, Option<String>)>,
    /// Kept so the file keeps them and settings that fit bring them back.
    unapplied: HashMap<ClientIdentity, (u32, Option<String>)>,
    reserved_names: NameMap<ClientIdentity>,
    address_use: AddressUse,
    static_persist: Option<Arc<OrderedFile>>,

    subnet_mask: u32,
    server_ip: u32,
    router: u32,
    exhausted: bool,
    cap: usize,
    dynamic_limited: bool,
    next_expiry: u64,
    shared: bool,
}

pub struct KeptReservations {
    applied: HashMap<ClientIdentity, (u32, Option<String>)>,
    unapplied: HashMap<ClientIdentity, (u32, Option<String>)>,
    file: Option<Arc<OrderedFile>>,
}

impl LeasePool {
    pub fn new(cfg: &DhcpConfig) -> Self {
        let (leases, log) = cfg.lease_file.clone().map(load_leases).unzip();
        let ended = Ended::load(cfg.lease_file.as_deref().map(ended_file));
        let mut static_persist = cfg.static_file.clone();
        let reservations = match cfg.static_file.as_deref().map(read_reservations) {
            Some(Ok(reservations)) => reservations,
            Some(Err(error)) => {
                onetdns_core::warn!(event = "dhcp4.reservations_restore_invalid", error = %error, "Could not read the DHCP static lease file; starting without saving static leases so the operator's file is not overwritten");
                static_persist = None;
                HashMap::new()
            }
            None => HashMap::new(),
        };
        let cap = dynamic_cap();
        let mut pool = LeasePool {
            start: u32::from(cfg.range_start),
            end: u32::from(cfg.range_end),
            lease_secs: cfg.lease_secs,
            leases: Leases::new(
                leases.unwrap_or_default(),
                range_len(cfg).min(cap),
                log,
                ended,
            ),
            set_aside: Vec::new(),
            offers: HashMap::new(),
            declined: HashMap::new(),
            reservations,
            unapplied: HashMap::new(),
            reserved_names: NameMap::default(),
            address_use: AddressUse::new(0, 0, 0),
            static_persist: static_persist.map(OrderedFile::hand_edited),
            subnet_mask: u32::from(cfg.subnet_mask),
            server_ip: u32::from(cfg.server_ip),
            router: u32::from(cfg.router),
            exhausted: false,
            cap,
            dynamic_limited: false,
            next_expiry: u64::MAX,
            shared: false,
        };
        pool.revalidate_loaded_state();
        pool.fit_records();
        pool.rebuild_indexes();

        pool.stage_reservations().write_or_warn();
        pool.save();
        pool
    }

    /// Another process may have saved leases to a lent file, so it is read before it moves.
    pub fn reconfigure(&mut self, cfg: &DhcpConfig) -> Result<ReservationSave, String> {
        let lease_file_moves =
            self.leases.log.as_ref().map(LeaseLog::path) != cfg.lease_file.as_deref();
        if lease_file_moves && !self.take_lease_file() {
            let path = self.leases.log.as_ref().map(LeaseLog::path);
            return Err(format!(
                "Could not read the saved DHCP leases in {}; the lease file can move once they are read",
                path.unwrap_or(std::path::Path::new("")).display()
            ));
        }
        if self.static_persist.as_ref().map(|file| file.path()) != cfg.static_file.as_deref() {
            if let Some(path) = cfg.static_file.as_deref() {
                if let Some(saved) = read_saved_reservations(path)? {
                    self.reservations = saved;
                    self.unapplied.clear();
                }
            }
            self.static_persist = cfg.static_file.clone().map(OrderedFile::hand_edited);
        } else {
            self.take_static_edits()?;
        }
        self.start = u32::from(cfg.range_start);
        self.end = u32::from(cfg.range_end);
        self.leases.departed.set_limit(range_len(cfg).min(self.cap));
        self.lease_secs = cfg.lease_secs;
        if lease_file_moves {
            self.leases.log = cfg.lease_file.clone().map(LeaseLog::new);
            let ended = cfg.lease_file.as_deref().map(ended_file);
            self.leases.ended.move_to(ended);
        }
        self.subnet_mask = u32::from(cfg.subnet_mask);
        self.server_ip = u32::from(cfg.server_ip);
        self.router = u32::from(cfg.router);
        self.offers.clear();
        self.exhausted = false;
        self.take_back_set_aside();
        self.revalidate_loaded_state();
        self.rebuild_indexes();
        Ok(self.stage_reservations())
    }

    pub fn kept_reservations(&self) -> KeptReservations {
        KeptReservations {
            applied: self.reservations.clone(),
            unapplied: self.unapplied.clone(),
            file: self.static_persist.clone(),
        }
    }

    pub fn restore_reservations(&mut self, kept: KeptReservations) {
        let path = self.static_persist.as_deref().map(OrderedFile::path);
        if path == kept.file.as_deref().map(OrderedFile::path) {
            return;
        }
        self.reservations = kept.applied;
        self.unapplied = kept.unapplied;
        self.static_persist = kept.file;
        self.revalidate_loaded_state();
        self.rebuild_indexes();
    }

    pub fn lend_lease_file(&mut self) {
        if let Some(log) = self.leases.log.as_mut() {
            log.lend();
        }
        self.leases.ended.lend();
    }

    /// Until the file is read no client is answered: its leases may be in use.
    #[must_use]
    pub fn take_lease_file(&mut self) -> bool {
        let Some(log) = self.leases.log.as_mut().filter(|log| log.lent()) else {
            return true;
        };
        let path = log.path().to_path_buf();
        let read = match read_leases(&path) {
            Ok(read) => read,
            Err(error) => {
                if log.unread() {
                    onetdns_core::warn!(event = "dhcp4.leases_reread_failed", path = %path.display(), %error, "Could not read the DHCP leases another process saved; answering no client until it can");
                }
                return false;
            }
        };
        if log.take_back() {
            onetdns_core::info!(event = "dhcp4.leases_reread", path = %path.display(), "Read the saved DHCP leases; answering clients again");
        }
        match read {
            Some(leases) => self.leases.take(leases),
            None => {
                onetdns_core::warn!(event = "dhcp4.leases_reread_unused", path = %path.display(), "The DHCP lease file is gone; keeping the leases this process has");
            }
        }
        self.leases.ended.take_back();
        self.leases.settle_records();
        self.offers.clear();
        self.revalidate_loaded_state();
        self.rebuild_indexes();
        true
    }

    fn take_back_set_aside(&mut self) {
        let held: HashSet<u32> = self.leases.values().map(|lease| lease.ip).collect();
        for (identity, lease) in std::mem::take(&mut self.set_aside) {
            if !self.leases.contains_key(&identity) && !held.contains(&lease.ip) {
                self.leases.insert(identity, lease);
            }
        }
    }

    fn under_cap(&mut self, entries: usize) -> bool {
        if entries < self.cap {
            if std::mem::replace(&mut self.dynamic_limited, false) {
                onetdns_core::info!(
                    event = "dhcp4.state_available",
                    entries,
                    limit = self.cap,
                    "DHCPv4 state is back under its share of memory"
                );
            }
            true
        } else {
            if !std::mem::replace(&mut self.dynamic_limited, true) {
                onetdns_core::warn!(
                    event = "dhcp4.state_limit",
                    entries,
                    limit = self.cap,
                    "DHCPv4 state fills its share of memory; new clients get no address"
                );
            }
            false
        }
    }

    fn dynamic_entries(&self) -> usize {
        self.leases
            .len()
            .saturating_add(self.offers.len())
            .saturating_add(self.declined.len())
    }

    fn admit_dynamic_after_removing(&mut self, removing: usize) -> bool {
        let entries = self.dynamic_entries().saturating_sub(removing);
        if !self.under_cap(entries) {
            return false;
        }
        let room = self.cap.saturating_sub(entries.saturating_add(1));
        self.leases.fit(room);
        true
    }

    fn put_lease(&mut self, identity: &ClientIdentity, lease: Lease) -> Option<Lease> {
        let old = self.leases.insert(identity.clone(), lease);
        self.fit_records();
        old
    }

    fn fit_records(&mut self) {
        let room = self.cap.saturating_sub(self.dynamic_entries());
        self.leases.fit(room);
    }

    /// Copies that peers hold could bring back a lease that ended early.
    pub fn share(&mut self) {
        self.shared = true;
    }

    fn end_early(&mut self, identity: &ClientIdentity) -> Option<Lease> {
        let lease = if self.shared {
            let lease = self.leases.get(identity)?;
            let end = End {
                changed: unix_now_ms().max(lease.changed.saturating_add(1)),
                until: lease.expiry,
            };
            self.next_expiry = self.next_expiry.min(end.until);
            self.leases.end(identity, end)?
        } else {
            self.leases.remove(identity)?
        };
        self.address_use.vacate(lease.ip);
        Some(lease)
    }

    /// After every version it replaces, whatever the clocks of the peers say.
    fn next_change(&self, identity: &ClientIdentity) -> u64 {
        let lease = self.leases.get(identity).map(|lease| lease.changed);
        let end = self.leases.ended.get(identity).map(|end| end.changed);
        lease
            .max(end)
            .map_or(0, |changed| changed.saturating_add(1))
            .max(unix_now_ms())
    }

    fn own_address_references(&self, identity: &ClientIdentity, ip: u32) -> u32 {
        u32::from(
            self.leases
                .get(identity)
                .is_some_and(|lease| lease.ip == ip),
        )
        .saturating_add(u32::from(
            self.offers
                .get(identity)
                .is_some_and(|(offered, _, _)| *offered == ip),
        ))
        .saturating_add(u32::from(
            self.reservations
                .get(identity)
                .is_some_and(|(reserved, _)| *reserved == ip),
        ))
    }

    fn address_used_by_other_inner(&self, identity: &ClientIdentity, ip: u32) -> bool {
        self.address_use.references(ip) > self.own_address_references(identity, ip)
    }

    pub(super) fn has_record(&mut self, identity: &ClientIdentity) -> bool {
        self.cleanup_expired(uptime().as_secs());
        self.leases.contains_key(identity)
    }

    pub(super) fn holds_lease(&mut self, identity: &ClientIdentity, ip: u32) -> bool {
        self.cleanup_expired(uptime().as_secs());
        self.leases
            .get(identity)
            .is_some_and(|lease| lease.ip == ip)
    }

    pub(super) fn grantable(&mut self, identity: &ClientIdentity, ip: u32) -> bool {
        self.cleanup_expired(uptime().as_secs());
        self.grantable_inner(identity, ip)
    }

    fn grantable_inner(&self, identity: &ClientIdentity, ip: u32) -> bool {
        self.gives(identity, ip) && !self.address_used_by_other_inner(identity, ip)
    }

    fn gives(&self, identity: &ClientIdentity, ip: u32) -> bool {
        match self.reservations.get(identity) {
            Some((reserved, _)) => *reserved == ip,
            None => self.in_dynamic_range(ip),
        }
    }

    pub(super) fn in_dynamic_range(&self, ip: u32) -> bool {
        ip >= self.start && ip <= self.end
    }

    fn rebuild_indexes(&mut self) {
        let mut address_use = AddressUse::new(
            self.start,
            self.end,
            self.dynamic_entries()
                .saturating_add(self.reservations.len())
                .saturating_add(4),
        );
        let net = self.server_ip & self.subnet_mask;
        let bcast = net | !self.subnet_mask;
        for ip in [self.server_ip, self.router, net, bcast] {
            if self.in_dynamic_range(ip) {
                address_use.occupy(ip);
            }
        }
        for lease in self.leases.values() {
            address_use.occupy(lease.ip);
        }
        for (ip, _, _) in self.offers.values() {
            address_use.occupy(*ip);
        }
        for ip in self.declined.keys() {
            address_use.occupy(*ip);
        }
        let mut reserved_names = NameMap::default();
        for (identity, (ip, hostname)) in &self.reservations {
            address_use.occupy(*ip);
            if let Some(name) = hostname {
                reserved_names.add(name, identity.clone());
            }
        }
        self.address_use = address_use;
        self.reserved_names = reserved_names;
        self.next_expiry = self
            .leases
            .values()
            .map(|lease| lease.expiry)
            .chain(self.offers.values().map(|(_, _, expiry)| *expiry))
            .chain(self.declined.values().copied())
            .chain([self.leases.ended.next_lapse()])
            .min()
            .unwrap_or(u64::MAX);
    }

    fn cleanup_expired(&mut self, now: u64) {
        if now < self.next_expiry {
            return;
        }
        let mut next_expiry = u64::MAX;
        let address_use = &mut self.address_use;
        self.leases.retain(|_, lease| {
            if lease.expiry <= now {
                address_use.vacate(lease.ip);
                false
            } else {
                next_expiry = next_expiry.min(lease.expiry);
                true
            }
        });
        self.offers.retain(|_, (ip, _, expiry)| {
            if *expiry <= now {
                address_use.vacate(*ip);
                false
            } else {
                next_expiry = next_expiry.min(*expiry);
                true
            }
        });
        self.declined.retain(|ip, expiry| {
            if *expiry <= now {
                address_use.vacate(*ip);
                false
            } else {
                next_expiry = next_expiry.min(*expiry);
                true
            }
        });
        self.leases.ended.lapse(now);
        self.next_expiry = next_expiry.min(self.leases.ended.next_lapse());
        self.leases.shrink_if_sparse();
        shrink_if_sparse(&mut self.offers);
        shrink_if_sparse(&mut self.declined);
        self.address_use.shrink_if_sparse();
    }

    /// The client could not talk, or would disturb the whole network.
    fn validate_reservation_ip(&self, ip: u32) -> Result<(), String> {
        let net = self.server_ip & self.subnet_mask;
        let bcast = net | !self.subnet_mask;
        if (ip & self.subnet_mask) != net {
            return Err(format!(
                "{} is outside the server subnet",
                Ipv4Addr::from(ip)
            ));
        }
        if ip == net || ip == bcast {
            return Err(format!(
                "{} is the network or broadcast address",
                Ipv4Addr::from(ip)
            ));
        }
        if ip == self.server_ip || ip == self.router {
            return Err(format!(
                "{} is the server or gateway address",
                Ipv4Addr::from(ip)
            ));
        }
        Ok(())
    }

    fn revalidate_loaded_state(&mut self) {
        let now = uptime().as_secs();
        let applied = std::mem::take(&mut self.reservations);
        let set_aside = std::mem::take(&mut self.unapplied);
        let mut claims: HashMap<u32, usize> = HashMap::new();
        for (ip, _) in applied.values().chain(set_aside.values()) {
            *claims.entry(*ip).or_default() += 1;
        }
        let listed = applied
            .into_iter()
            .map(|entry| (entry, true))
            .chain(set_aside.into_iter().map(|entry| (entry, false)));
        for ((identity, entry), was_applied) in listed {
            let fits = match claims.get(&entry.0) {
                // The file does not say which of two assignments to one address it meant.
                Some(&claimed) if claimed > 1 => Err(format!(
                    "{} is claimed by another static assignment too",
                    Ipv4Addr::from(entry.0)
                )),
                _ => self.validate_reservation_ip(entry.0),
            };
            if let Err(reason) = fits {
                if was_applied {
                    onetdns_core::warn!(event = "dhcp4.static_entry_invalid", identity = %identity.to_text(), %reason, "Not applying a DHCP static assignment that does not fit the current settings; the static lease file keeps it");
                }
                self.unapplied.insert(identity, entry);
            } else {
                self.reservations.insert(identity, entry);
            }
        }
        let reservation_owners: std::collections::HashMap<u32, ClientIdentity> = self
            .reservations
            .iter()
            .map(|(identity, (ip, _))| (*ip, identity.clone()))
            .collect();
        let (mask, server_ip, router) = (self.subnet_mask, self.server_ip, self.router);
        let net = server_ip & mask;
        let bcast = net | !mask;
        let mut lease_ips = HashSet::new();
        // A lease keeps its address until it ends, since its client still uses it.
        let removed = self.leases.retain(|identity, lease| {
            let reserved_by_other = reservation_owners
                .get(&lease.ip)
                .is_some_and(|owner| owner != identity);
            let usable =
                lease.ip & mask == net && ![net, bcast, server_ip, router].contains(&lease.ip);
            let live = lease.expiry > now;
            let valid = live && usable && !reserved_by_other && lease_ips.insert(lease.ip);
            if live && !valid {
                onetdns_core::warn!(event = "dhcp4.stale_lease_dropped", identity = %identity.to_text(), ip = %Ipv4Addr::from(lease.ip), "Not using a saved DHCP lease outside the current subnet or on an address another client holds or is assigned");
            }
            valid
        });
        self.set_aside = removed
            .into_iter()
            .filter(|(_, lease)| lease.expiry > now)
            .collect();
    }

    pub(super) fn offer(&mut self, identity: &ClientIdentity, xid: u32, ip: u32) -> bool {
        let now = uptime().as_secs();
        self.cleanup_expired(now);
        let leased = self
            .leases
            .get(identity)
            .filter(|lease| lease.ip == ip)
            .map(|lease| lease.expiry);
        if leased.is_some_and(|expiry| expiry >= now.saturating_add(OFFER_SECS)) {
            return true;
        }
        self.hold_offer(identity, xid, ip) || leased.is_some()
    }

    pub(crate) fn hold_offer(&mut self, identity: &ClientIdentity, xid: u32, ip: u32) -> bool {
        let now = uptime().as_secs();
        self.cleanup_expired(now);
        if !self.offers.contains_key(identity) && !self.admit_dynamic_after_removing(0) {
            return false;
        }
        let expiry = now.saturating_add(OFFER_SECS);
        match self.offers.insert(identity.clone(), (ip, xid, expiry)) {
            Some((old_ip, _, _)) if old_ip != ip => {
                self.address_use.vacate(old_ip);
                self.address_use.occupy(ip);
            }
            None => self.address_use.occupy(ip),
            _ => {}
        }
        self.next_expiry = self.next_expiry.min(expiry);
        true
    }

    /// Another address or transaction means the offer was another server's.
    pub(super) fn consume_offer(&mut self, identity: &ClientIdentity, xid: u32, ip: u32) -> bool {
        let now = uptime().as_secs();
        self.cleanup_expired(now);
        let valid = matches!(
            self.offers.get(identity),
            Some((held, held_xid, expiry)) if *held == ip && *held_xid == xid && *expiry > now
        );
        if valid {
            if let Some((removed_ip, _, _)) = self.offers.remove(identity) {
                self.address_use.vacate(removed_ip);
            }
        }
        valid
    }

    /// Only the holder may decline, or a few messages would empty the range.
    pub(crate) fn decline(&mut self, identity: &ClientIdentity, ip: u32) {
        let now = uptime().as_secs();
        self.cleanup_expired(now);
        let owns = self
            .offers
            .get(identity)
            .map(|(oip, ..)| *oip == ip)
            .unwrap_or(false)
            || self
                .leases
                .get(identity)
                .is_some_and(|lease| lease.ip == ip && lease.expiry > now);
        if !owns {
            return;
        }
        if !self.declined.contains_key(&ip) {
            let removing = usize::from(self.leases.contains_key(identity))
                .saturating_add(usize::from(self.offers.contains_key(identity)));
            if !self.admit_dynamic_after_removing(removing) {
                return;
            }
        }
        self.end_early(identity);
        if let Some((removed_ip, _, _)) = self.offers.remove(identity) {
            self.address_use.vacate(removed_ip);
        }
        // A static address the client found taken is held back too: it would get it again.
        let expiry = lease_expiry(now, self.lease_secs);
        if self.declined.insert(ip, expiry).is_none() {
            self.address_use.occupy(ip);
        }
        self.next_expiry = self.next_expiry.min(expiry);
        self.fit_records();
    }

    /// Only what `grantable` allows, as the request after any other offer gets a NAK.
    pub(crate) fn allocate(&mut self, identity: &ClientIdentity) -> Option<u32> {
        let now = uptime().as_secs();
        self.cleanup_expired(now);
        if let Some(&(ip, _)) = self.reservations.get(identity) {
            return self.grantable_inner(identity, ip).then_some(ip);
        }
        let offered = self
            .offers
            .get(identity)
            .filter(|(_, _, expiry)| *expiry > now)
            .map(|(ip, _, _)| *ip);
        let leased = self
            .leases
            .get(identity)
            .filter(|lease| lease.expiry > now)
            .map(|lease| lease.ip);
        if let Some(ip) = offered
            .into_iter()
            .chain(leased)
            .find(|&ip| self.grantable_inner(identity, ip))
        {
            return Some(ip);
        }
        if !self.offers.contains_key(identity) && !self.admit_dynamic_after_removing(0) {
            return None;
        }

        let picked = self.address_use.find_free();
        match (picked, self.exhausted) {
            (None, false) => {
                self.exhausted = true;
                onetdns_core::warn!(event = "dhcp4.pool_exhausted", range_start = %Ipv4Addr::from(self.start), range_end = %Ipv4Addr::from(self.end), indexed_addresses = self.address_use.len(), "DHCP address range is full; new devices cannot get an address");
            }
            (Some(_), true) => {
                self.exhausted = false;
                onetdns_core::info!(event = "dhcp4.pool_available", range_start = %Ipv4Addr::from(self.start), range_end = %Ipv4Addr::from(self.end), "DHCP address range has free addresses again");
            }
            _ => {}
        }
        picked
    }

    pub(crate) fn reservation_ip(&self, identity: &ClientIdentity) -> Option<u32> {
        self.reservations.get(identity).map(|(ip, _)| *ip)
    }

    /// Set-aside assignments count: two claims on one address set both aside.
    pub(crate) fn is_reserved_by_other(&self, ip: u32, identity: &ClientIdentity) -> bool {
        self.reservations
            .iter()
            .chain(&self.unapplied)
            .any(|(owner, (reserved, _))| *reserved == ip && owner != identity)
    }

    fn take_static_edits(&mut self) -> Result<bool, String> {
        let Some(file) = &self.static_persist else {
            return Ok(false);
        };
        let edited = read_edited_reservations(file).map_err(|error| {
            format!("{error}. Static assignments stay unchanged until the file can be read")
        })?;
        let Some(reservations) = edited else {
            return Ok(false);
        };
        onetdns_core::info!(event = "dhcp4.static_file_reread", path = %file.path().display(), entries = reservations.len(), "The DHCP static lease file was edited; applying it before saving over it");
        self.reservations = reservations;
        self.unapplied.clear();
        Ok(true)
    }

    /// Another client's lease on the address stays until `reclaim_reserved_address`.
    pub fn add_reservation(
        &mut self,
        identity: ClientIdentity,
        ip: u32,
        hostname: Option<String>,
    ) -> Result<ReservationSave, String> {
        if self.take_static_edits()? {
            self.revalidate_loaded_state();
            self.rebuild_indexes();
        }
        if hostname
            .as_deref()
            .is_some_and(|value| !valid_host_label(value))
        {
            return Err(
                "hostname must be one DNS label of 1 to 63 bytes without dots, spaces or control characters"
                    .to_string(),
            );
        }
        self.validate_reservation_ip(ip)?;
        if self.is_reserved_by_other(ip, &identity) {
            return Err(format!(
                "IP {} is already reserved for another client identifier",
                Ipv4Addr::from(ip)
            ));
        }
        let undo = self.assignments_of(&identity);
        self.unapplied.remove(&identity);
        let previous = self
            .reservations
            .insert(identity.clone(), (ip, hostname.clone()));
        if let Some((_, Some(name))) = &previous {
            self.reserved_names.remove(name, &identity);
        }
        if let Some(name) = &hostname {
            self.reserved_names.add(name, identity);
        }
        match previous {
            Some((old_ip, _)) if old_ip != ip => {
                self.address_use.vacate(old_ip);
                self.address_use.occupy(ip);
            }
            None => self.address_use.occupy(ip),
            _ => {}
        }
        Ok(ReservationSave {
            undo: Some(undo),
            ..self.stage_reservations()
        })
    }

    fn assignments_of(&self, identity: &ClientIdentity) -> Assignments {
        Assignments {
            identity: identity.clone(),
            applied: self.reservations.get(identity).cloned(),
            set_aside: self.unapplied.get(identity).cloned(),
        }
    }

    /// Under the pool lock, so no client gets a change before it is saved.
    pub fn write_or_undo(&mut self, mut save: ReservationSave) -> Result<(), String> {
        let undo = save.undo.take();
        let written = save.write();
        if let (Err(_), Some(undo)) = (&written, undo) {
            self.reservations.remove(&undo.identity);
            self.unapplied.remove(&undo.identity);
            if let Some(entry) = undo.applied {
                self.reservations.insert(undo.identity.clone(), entry);
            }
            if let Some(entry) = undo.set_aside {
                self.unapplied.insert(undo.identity, entry);
            }
            self.rebuild_indexes();
        }
        written
    }

    /// Only once the assignment is saved, as a restart forgets an unsaved one.
    pub fn reclaim_reserved_address(&mut self, identity: &ClientIdentity) {
        let Some(&(ip, _)) = self.reservations.get(identity) else {
            return;
        };
        self.cleanup_expired(uptime().as_secs());
        let others: Vec<ClientIdentity> = self
            .leases
            .iter()
            .filter(|(owner, lease)| lease.ip == ip && *owner != identity)
            .map(|(owner, _)| owner.clone())
            .collect();
        for owner in &others {
            self.end_early(owner);
        }
        if !others.is_empty() {
            self.fit_records();
            self.leases.shrink_if_sparse();
        }
    }

    pub fn remove_reservation(
        &mut self,
        identity: &ClientIdentity,
    ) -> Result<Option<ReservationSave>, String> {
        if self.take_static_edits()? {
            self.revalidate_loaded_state();
            self.rebuild_indexes();
        }
        let undo = self.assignments_of(identity);
        if let Some((ip, hostname)) = self.reservations.remove(identity) {
            if let Some(name) = hostname {
                self.reserved_names.remove(&name, identity);
            }
            self.address_use.vacate(ip);
            shrink_if_sparse(&mut self.reservations);
            self.address_use.shrink_if_sparse();
        } else if self.unapplied.remove(identity).is_none() {
            return Ok(None);
        }
        Ok(Some(ReservationSave {
            undo: Some(undo),
            ..self.stage_reservations()
        }))
    }

    pub fn reservations(&self) -> Vec<ReservationInfo<'_>> {
        let mut out: Vec<_> = self
            .reservations
            .iter()
            .map(|(identity, (ip, hostname))| ReservationInfo {
                identity,
                ip: Ipv4Addr::from(*ip),
                hostname: hostname.as_deref(),
            })
            .collect();
        out.sort_unstable_by_key(|reservation| reservation.ip);
        out
    }

    /// Lease names become DNS names, and hosts look some of them up for a proxy or a tunnel.
    fn client_may_use(&self, identity: &ClientIdentity, name: &str, now: u64) -> bool {
        const DISCOVERY_NAMES: [&str; 2] = ["wpad", "isatap"];
        if DISCOVERY_NAMES
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(name))
        {
            return false;
        }
        let mut buf = [0u8; MAX_HOSTNAME];
        let Some(key) = hostname_key(name.as_bytes(), &mut buf) else {
            return false;
        };
        let own_ip = self.leases.get(identity).map(|lease| lease.ip);
        !self
            .reserved_names
            .holders(key)
            .iter()
            .any(|owner| owner != identity)
            && !self.leases.names.read().held_by_other(key, own_ip, now)
    }

    pub fn commit(
        &mut self,
        identity: &ClientIdentity,
        mac: [u8; 6],
        ip: u32,
        hostname: Option<String>,
    ) -> bool {
        if hostname
            .as_deref()
            .is_some_and(|value| !valid_hostname(value))
        {
            return false;
        }
        let now = uptime().as_secs();
        let previous = self
            .leases
            .get(identity)
            .and_then(|lease| lease.hostname.clone());
        let hostname = self
            .reservations
            .get(identity)
            .and_then(|(_, reserved)| reserved.clone())
            .or_else(|| {
                [hostname, previous]
                    .into_iter()
                    .flatten()
                    .find(|name| self.client_may_use(identity, name, now))
            });
        self.cleanup_expired(now);
        if !self.leases.contains_key(identity) {
            let removing = usize::from(self.offers.contains_key(identity));
            if !self.admit_dynamic_after_removing(removing) {
                return false;
            }
        }
        // A lease shorter than the one the client holds reaches it only if this ACK does.
        let held = self
            .leases
            .get(identity)
            .filter(|lease| lease.ip == ip)
            .map_or(0, |lease| lease.expiry);
        let lease = Lease {
            mac,
            ip,
            expiry: lease_expiry(now, self.lease_secs).max(held),
            hostname,
            changed: self.next_change(identity),
        };
        self.hold(identity, lease);
        true
    }

    fn hold(&mut self, identity: &ClientIdentity, lease: Lease) {
        if let Some((offer_ip, _, _)) = self.offers.remove(identity) {
            self.address_use.vacate(offer_ip);
        }
        let (ip, expiry) = (lease.ip, lease.expiry);
        match self.put_lease(identity, lease) {
            Some(old) if old.ip != ip => {
                self.address_use.vacate(old.ip);
                self.address_use.occupy(ip);
            }
            None => self.address_use.occupy(ip),
            _ => {}
        }
        self.next_expiry = self.next_expiry.min(expiry);
    }

    pub fn release(&mut self, identity: &ClientIdentity, ip: u32) {
        if self
            .leases
            .get(identity)
            .is_some_and(|lease| lease.ip == ip)
        {
            self.end_early(identity);
            self.fit_records();
            self.leases.shrink_if_sparse();
            self.address_use.shrink_if_sparse();
        }
    }

    pub(crate) fn active(&self) -> usize {
        self.leased().count()
    }

    pub fn names(&self) -> LeaseNameIndex {
        self.leases.names.clone()
    }

    pub fn holders(&self) -> Arc<SnapshotCell<LeaseHolders>> {
        Arc::clone(&self.leases.holders)
    }

    pub fn departed(&self, mac: [u8; 6]) -> Option<(String, u64)> {
        let (name, at) = self.leases.departed.get(mac)?;
        let clocks = Clocks::now();
        let ago = clocks.uptime.saturating_sub(at);
        Some((name.to_owned(), clocks.wall.saturating_sub(ago)))
    }

    pub fn leased(&self) -> impl Iterator<Item = LeaseInfo<'_>> {
        let clocks = Clocks::now();
        self.leases
            .iter()
            .filter(move |(_, lease)| lease.expiry > clocks.uptime)
            .map(move |(identity, lease)| LeaseInfo {
                identity,
                mac: lease.mac,
                ip: Ipv4Addr::from(lease.ip),
                expiry_unix: clocks.wall_of(lease.expiry),
                hostname: lease.hostname.as_deref(),
            })
    }

    pub fn by_address(&self) -> Vec<LeaseInfo<'_>> {
        let mut out = Vec::with_capacity(self.leases.len());
        out.extend(self.leased());
        out.sort_unstable_by_key(|lease| lease.ip);
        out
    }

    /// Written after the pool lock is released and before the clients are answered.
    pub(crate) fn take_save(&mut self) -> Save {
        self.cleanup_expired(uptime().as_secs());
        self.leases.publish_holders();
        let leases = &self.leases.map;
        let whole = |clocks: Clocks| lease_file_text(clocks, leases);
        Save {
            leases: self
                .leases
                .log
                .as_mut()
                .and_then(|log| log.stage(leases.len(), whole)),
            ended: self.leases.ended.stage(),
        }
    }

    pub(crate) fn save(&mut self) {
        self.take_save().write();
    }

    fn stage_reservations(&self) -> ReservationSave {
        let write = self.static_persist.as_ref().map(|file| {
            file.replace(reservation_file_text(
                self.reservations.iter().chain(&self.unapplied),
            ))
        });
        ReservationSave { write, undo: None }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp/pool/mod.rs"]
mod tests;
