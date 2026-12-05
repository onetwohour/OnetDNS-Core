//! The address pool: leases, offers not yet confirmed, declined addresses and static
//! assignments.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use onetdns_core::unix_now;

use super::message::{valid_hostname, ClientIdentity};
use super::names::{hostname_key, LeaseNameIndex, NameMap, MAX_HOSTNAME};
use super::store::{
    lease_file_text, load_leases, read_reservations, write_leases, write_reservations,
};
use super::{shrink_map_if_sparse, DhcpConfig, Lease, MAX_STATE_ENTRIES};

/// An infinite lease on the wire stays infinite here.
fn lease_expiry(now: u64, lease: u32) -> u64 {
    if lease == u32::MAX {
        u64::MAX
    } else {
        now.saturating_add(u64::from(lease))
    }
}

/// Writes pending lease changes without holding the pool lock during the write.
pub fn save_unlocked(pool: &std::sync::Mutex<LeasePool>) {
    use onetdns_core::MutexExt;
    let save = pool.lock_recover().take_save();
    if let Some(save) = save {
        write_leases(&save);
    }
}

/// The lease table. Changes go through these methods so the name index follows them.
struct Leases {
    map: HashMap<ClientIdentity, Lease>,
    names: LeaseNameIndex,
}

impl std::ops::Deref for Leases {
    type Target = HashMap<ClientIdentity, Lease>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl Leases {
    fn new(map: HashMap<ClientIdentity, Lease>) -> Self {
        let names = LeaseNameIndex::default();
        {
            let mut index = names.write();
            for lease in map.values() {
                index.learn(lease);
            }
        }
        Self { map, names }
    }

    fn insert(&mut self, identity: ClientIdentity, lease: Lease) -> Option<Lease> {
        self.names.write().replace(self.map.get(&identity), &lease);
        self.map.insert(identity, lease)
    }

    fn remove(&mut self, identity: &ClientIdentity) -> Option<Lease> {
        let lease = self.map.remove(identity)?;
        self.names.write().forget(&lease);
        Some(lease)
    }

    /// Takes the index lock once, for the removed leases only.
    fn retain(&mut self, mut keep: impl FnMut(&ClientIdentity, &Lease) -> bool) {
        let removed: Vec<Lease> = self
            .map
            .extract_if(|identity, lease| !keep(identity, lease))
            .map(|(_, lease)| lease)
            .collect();
        if removed.iter().any(|lease| lease.hostname.is_some()) {
            let mut names = self.names.write();
            for lease in &removed {
                names.forget(lease);
            }
        }
    }

    fn shrink_if_sparse(&mut self) {
        shrink_map_if_sparse(&mut self.map);
        self.names.write().shrink_if_sparse();
    }
}

pub struct LeaseInfo {
    pub identity: ClientIdentity,
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub expiry_unix: u64,
    pub hostname: Option<String>,
}

pub struct ReservationInfo {
    pub identity: ClientIdentity,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
}

/// Leases, plus offers not yet confirmed and declined addresses: an offered address must not go
/// to another client before the offer expires.
pub struct LeasePool {
    start: u32,
    end: u32,
    lease_secs: u32,
    leases: Leases,
    persist: Option<std::sync::Arc<crate::atomic_file::OrderedFile>>,
    /// Lease changes not yet taken by `take_save`.
    unsaved: bool,

    /// Offered but not yet confirmed: address, transaction ID, expiry.
    offers: HashMap<ClientIdentity, (u32, u32, u64)>,

    /// Addresses a client reported in use, held back until the given time.
    declined: HashMap<u32, u64>,

    reservations: HashMap<ClientIdentity, (u32, Option<String>)>,
    reserved_names: NameMap<ClientIdentity>,
    /// References per address from leases, offers, declines and static assignments, so picking a
    /// free address does not copy the tables.
    address_use: HashMap<u32, u32>,
    static_persist: Option<PathBuf>,

    subnet_mask: u32,
    server_ip: u32,
    router: u32,
    /// Whether the exhausted-range warning was logged, so it is not repeated per request.
    exhausted: bool,
    /// Whether reaching the dynamic state cap was logged.
    dynamic_limited: bool,
    /// Whether reaching the static assignment cap was logged.
    reservations_limited: bool,
    /// Where the next free-address search starts.
    allocation_cursor: u32,
    /// Earliest expiry among leases, offers and declines.
    next_expiry: u64,
}

impl LeasePool {
    /// Rechecks what it reads against the current config: an address from an old range reaches
    /// nothing.
    pub fn new(cfg: &DhcpConfig) -> Self {
        let leases = cfg
            .lease_file
            .as_deref()
            .map(load_leases)
            .unwrap_or_default();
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
        let mut pool = LeasePool {
            start: u32::from(cfg.range_start),
            end: u32::from(cfg.range_end),
            lease_secs: cfg.lease_secs,
            leases: Leases::new(leases),
            persist: cfg
                .lease_file
                .clone()
                .map(crate::atomic_file::OrderedFile::new),
            unsaved: false,
            offers: HashMap::new(),
            declined: HashMap::new(),
            reservations,
            reserved_names: NameMap::default(),
            address_use: HashMap::new(),
            static_persist,
            subnet_mask: u32::from(cfg.subnet_mask),
            server_ip: u32::from(cfg.server_ip),
            router: u32::from(cfg.router),
            exhausted: false,
            dynamic_limited: false,
            reservations_limited: false,
            allocation_cursor: u32::from(cfg.range_start),
            next_expiry: u64::MAX,
        };
        pool.revalidate_loaded_state();
        pool.rebuild_indexes();

        pool.save_static();
        pool.unsaved = true;
        pool.save();
        pool
    }

    /// Keeps the leases across a service restart: a new pool would hand out addresses already in
    /// use. Reads the new static assignment file if it exists, else writes the current assignments
    /// to it. On failure the pool is unchanged.
    pub fn reconfigure(&mut self, cfg: &DhcpConfig) -> Result<(), String> {
        if cfg.static_file != self.static_persist {
            if let Some(path) = cfg.static_file.as_deref() {
                if path.exists() {
                    self.reservations = read_reservations(path)?;
                }
            }
            self.static_persist = cfg.static_file.clone();
        }
        self.start = u32::from(cfg.range_start);
        self.end = u32::from(cfg.range_end);
        self.lease_secs = cfg.lease_secs;
        if self.persist.as_ref().map(|file| file.path()) != cfg.lease_file.as_deref() {
            self.persist = cfg
                .lease_file
                .clone()
                .map(crate::atomic_file::OrderedFile::new);
        }
        self.subnet_mask = u32::from(cfg.subnet_mask);
        self.server_ip = u32::from(cfg.server_ip);
        self.router = u32::from(cfg.router);
        self.offers.clear();
        self.exhausted = false;
        self.allocation_cursor = self.start;
        self.revalidate_loaded_state();
        self.rebuild_indexes();
        self.save_static();
        self.unsaved = true;
        Ok(())
    }

    /// Keeps state under its cap and logs reaching and leaving the cap once each.
    fn admit_state(limited: &mut bool, kind: &'static str, entries: usize) -> bool {
        if entries < MAX_STATE_ENTRIES {
            if std::mem::replace(limited, false) {
                onetdns_core::info!(
                    event = "dhcp4.state_available",
                    kind = kind,
                    entries,
                    limit = MAX_STATE_ENTRIES,
                    "DHCPv4 state is back under its limit"
                );
            }
            true
        } else {
            if !std::mem::replace(limited, true) {
                onetdns_core::warn!(
                    event = "dhcp4.state_limit",
                    kind = kind,
                    entries,
                    limit = MAX_STATE_ENTRIES,
                    "DHCPv4 state reached its limit; not accepting new entries"
                );
            }
            false
        }
    }

    /// Leases, offers and declines share one budget for remote input.
    fn dynamic_entries(&self) -> usize {
        self.leases
            .len()
            .saturating_add(self.offers.len())
            .saturating_add(self.declined.len())
    }

    /// Reserves one dynamic slot, not counting the entries this transition removes.
    fn admit_dynamic_after_removing(&mut self, removing: usize) -> bool {
        let entries = self.dynamic_entries().saturating_sub(removing);
        Self::admit_state(&mut self.dynamic_limited, "dynamic", entries)
    }

    fn occupy_in(address_use: &mut HashMap<u32, u32>, ip: u32) {
        let count = address_use.entry(ip).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn vacate_in(address_use: &mut HashMap<u32, u32>, ip: u32) {
        let Some(count) = address_use.get_mut(&ip) else {
            return;
        };
        if *count <= 1 {
            address_use.remove(&ip);
        } else {
            *count -= 1;
        }
    }

    /// How many of this client's leases, offers and static assignments point at `ip`.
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

    /// Expects the caller to have cleaned up expired state.
    fn address_used_by_other_inner(&self, identity: &ClientIdentity, ip: u32) -> bool {
        self.address_use.get(&ip).copied().unwrap_or(0) > self.own_address_references(identity, ip)
    }

    pub(super) fn has_record(&mut self, identity: &ClientIdentity) -> bool {
        self.cleanup_expired(unix_now());
        self.leases.contains_key(identity)
    }

    pub(super) fn address_used_by_other(&mut self, identity: &ClientIdentity, ip: u32) -> bool {
        self.cleanup_expired(unix_now());
        self.address_used_by_other_inner(identity, ip)
    }

    pub(super) fn in_dynamic_range(&self, ip: u32) -> bool {
        ip >= self.start && ip <= self.end
    }

    fn rebuild_indexes(&mut self) {
        let mut address_use = HashMap::with_capacity(
            self.dynamic_entries()
                .saturating_add(self.reservations.len())
                .saturating_add(4),
        );
        let net = self.server_ip & self.subnet_mask;
        let bcast = net | !self.subnet_mask;
        for ip in [self.server_ip, self.router, net, bcast] {
            if self.in_dynamic_range(ip) {
                Self::occupy_in(&mut address_use, ip);
            }
        }
        for lease in self.leases.values() {
            Self::occupy_in(&mut address_use, lease.ip);
        }
        for (ip, _, _) in self.offers.values() {
            Self::occupy_in(&mut address_use, *ip);
        }
        for ip in self.declined.keys() {
            Self::occupy_in(&mut address_use, *ip);
        }
        let mut reserved_names = NameMap::default();
        for (identity, (ip, hostname)) in &self.reservations {
            Self::occupy_in(&mut address_use, *ip);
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
            .min()
            .unwrap_or(u64::MAX);
    }

    /// Constant time until the earliest expiry; then sweeps expired state once.
    fn cleanup_expired(&mut self, now: u64) {
        if now < self.next_expiry {
            return;
        }
        let mut next_expiry = u64::MAX;
        let address_use = &mut self.address_use;
        self.leases.retain(|_, lease| {
            if lease.expiry <= now {
                Self::vacate_in(address_use, lease.ip);
                false
            } else {
                next_expiry = next_expiry.min(lease.expiry);
                true
            }
        });
        self.offers.retain(|_, (ip, _, expiry)| {
            if *expiry <= now {
                Self::vacate_in(address_use, *ip);
                false
            } else {
                next_expiry = next_expiry.min(*expiry);
                true
            }
        });
        self.declined.retain(|ip, expiry| {
            if *expiry <= now {
                Self::vacate_in(address_use, *ip);
                false
            } else {
                next_expiry = next_expiry.min(*expiry);
                true
            }
        });
        self.next_expiry = next_expiry;
        self.leases.shrink_if_sparse();
        shrink_map_if_sparse(&mut self.offers);
        shrink_map_if_sparse(&mut self.declined);
        shrink_map_if_sparse(&mut self.address_use);
    }

    /// Picks a free address from the use index and a rotating cursor.
    fn pick_available(&mut self) -> Option<u32> {
        if self.start > self.end {
            return None;
        }
        let span = u64::from(self.end) - u64::from(self.start) + 1;
        let probes = span.min(self.address_use.len().saturating_add(1) as u64);
        let mut candidate =
            if self.allocation_cursor >= self.start && self.allocation_cursor <= self.end {
                self.allocation_cursor
            } else {
                self.start
            };
        for _ in 0..probes {
            let next = if candidate == self.end {
                self.start
            } else {
                candidate + 1
            };
            if !self.address_use.contains_key(&candidate) {
                self.allocation_cursor = next;
                return Some(candidate);
            }
            candidate = next;
        }
        self.allocation_cursor = candidate;
        None
    }

    /// Refuses addresses outside the subnet, the network and broadcast addresses, and the server
    /// and gateway addresses: the client could not talk, or would disturb the whole network.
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

    /// Drops overlapping static assignments, leases outside the range, and leases on another
    /// client's static address.
    fn revalidate_loaded_state(&mut self) {
        let now = unix_now();
        let mut seen = std::collections::HashSet::new();
        let invalid_reservations: Vec<ClientIdentity> = self
            .reservations
            .iter()
            .filter_map(|(identity, (ip, _))| {
                let invalid = self.validate_reservation_ip(*ip).is_err() || !seen.insert(*ip);
                invalid.then(|| identity.clone())
            })
            .collect();
        for identity in invalid_reservations {
            self.reservations.remove(&identity);
            onetdns_core::warn!(event = "dhcp4.static_entry_invalid", identity = %identity.to_text(), "Skipped an invalid DHCP static lease entry");
        }
        let reservation_owners: std::collections::HashMap<u32, ClientIdentity> = self
            .reservations
            .iter()
            .map(|(identity, (ip, _))| (*ip, identity.clone()))
            .collect();
        let reservations = &self.reservations;
        let start = self.start;
        let end = self.end;
        let server_ip = self.server_ip;
        let router = self.router;
        let net = server_ip & self.subnet_mask;
        let bcast = net | !self.subnet_mask;
        let mut lease_ips = std::collections::HashSet::new();
        self.leases.retain(|identity, lease| {
            let reserved_by_other = reservation_owners
                .get(&lease.ip)
                .is_some_and(|owner| owner != identity);
            let address_allowed = match reservations.get(identity) {
                Some((reserved, _)) => *reserved == lease.ip,
                None => {
                    lease.ip >= start
                        && lease.ip <= end
                        && lease.ip != server_ip
                        && lease.ip != router
                        && lease.ip != net
                        && lease.ip != bcast
                }
            };
            let valid = lease.expiry > now
                && address_allowed
                && !reserved_by_other
                && lease_ips.insert(lease.ip);
            if !valid {
                onetdns_core::warn!(event = "dhcp4.stale_lease_dropped", identity = %identity.to_text(), ip = %Ipv4Addr::from(lease.ip), "Removed saved leases outside the current DHCP address range");
            }
            valid
        });
    }

    pub fn hold_offer(&mut self, identity: &ClientIdentity, xid: u32, ip: u32) -> bool {
        let now = unix_now();
        self.cleanup_expired(now);
        if !self.offers.contains_key(identity) && !self.admit_dynamic_after_removing(0) {
            return false;
        }
        let expiry = now.saturating_add(60);
        match self.offers.insert(identity.clone(), (ip, xid, expiry)) {
            Some((old_ip, _, _)) if old_ip != ip => {
                Self::vacate_in(&mut self.address_use, old_ip);
                Self::occupy_in(&mut self.address_use, ip);
            }
            None => Self::occupy_in(&mut self.address_use, ip),
            _ => {}
        }
        self.next_expiry = self.next_expiry.min(expiry);
        true
    }

    /// Both the transaction ID and the address must match; otherwise this server would confirm an
    /// address another server offered.
    pub(super) fn consume_offer(&mut self, identity: &ClientIdentity, xid: u32, ip: u32) -> bool {
        let now = unix_now();
        self.cleanup_expired(now);
        let valid = matches!(
            self.offers.get(identity),
            Some((held, held_xid, expiry)) if *held == ip && *held_xid == xid && *expiry > now
        );
        if valid {
            if let Some((removed_ip, _, _)) = self.offers.remove(identity) {
                Self::vacate_in(&mut self.address_use, removed_ip);
            }
        }
        valid
    }

    /// Only the address's holder can decline it; otherwise a few messages would empty the range.
    pub fn decline(&mut self, identity: &ClientIdentity, ip: u32) {
        let now = unix_now();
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
        if owns && !self.declined.contains_key(&ip) {
            let removing = usize::from(self.leases.contains_key(identity))
                .saturating_add(usize::from(self.offers.contains_key(identity)));
            if !self.admit_dynamic_after_removing(removing) {
                return;
            }
        }
        if let Some(lease) = self.leases.remove(identity) {
            Self::vacate_in(&mut self.address_use, lease.ip);
            self.unsaved = true;
        }
        if let Some((removed_ip, _, _)) = self.offers.remove(identity) {
            Self::vacate_in(&mut self.address_use, removed_ip);
        }
        if owns && self.in_dynamic_range(ip) {
            let expiry = now.saturating_add(600);
            if self.declined.insert(ip, expiry).is_none() {
                Self::occupy_in(&mut self.address_use, ip);
            }
            self.next_expiry = self.next_expiry.min(expiry);
        }
    }

    /// The static address, else the address already held, else the first free one. Offered and
    /// declined addresses are skipped.
    pub fn allocate(&mut self, identity: &ClientIdentity) -> Option<u32> {
        if let Some((ip, _)) = self.reservations.get(identity) {
            return Some(*ip);
        }
        let now = unix_now();
        self.cleanup_expired(now);
        if let Some((ip, _, expiry)) = self.offers.get(identity) {
            if *expiry > now {
                return Some(*ip);
            }
        }
        if let Some(l) = self.leases.get(identity) {
            if l.expiry > now {
                return Some(l.ip);
            }
        }
        if !self.admit_dynamic_after_removing(0) {
            return None;
        }

        let picked = self.pick_available();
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

    pub fn reservation_ip(&self, identity: &ClientIdentity) -> Option<u32> {
        self.reservations.get(identity).map(|(ip, _)| *ip)
    }

    pub fn is_reserved_by_other(&self, ip: u32, identity: &ClientIdentity) -> bool {
        self.reservations
            .iter()
            .any(|(owner, (reserved, _))| *reserved == ip && owner != identity)
    }

    /// Removes another client's lease on that address; otherwise two clients share it.
    pub fn add_reservation(
        &mut self,
        identity: ClientIdentity,
        ip: u32,
        hostname: Option<String>,
    ) -> Result<(), String> {
        if hostname
            .as_deref()
            .is_some_and(|value| !valid_hostname(value))
        {
            return Err(
                "hostname must be 1 to 255 bytes and cannot contain spaces or control characters"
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
        if !self.reservations.contains_key(&identity)
            && !Self::admit_state(
                &mut self.reservations_limited,
                "reservations",
                self.reservations.len(),
            )
        {
            return Err(format!(
                "At most {MAX_STATE_ENTRIES} DHCPv4 static assignments are allowed"
            ));
        }
        let now = unix_now();
        let stale: Vec<ClientIdentity> = self
            .leases
            .iter()
            .filter(|(owner, lease)| lease.ip == ip && lease.expiry > now && *owner != &identity)
            .map(|(owner, _)| owner.clone())
            .collect();
        let freed = !stale.is_empty();
        for owner in stale {
            if let Some(lease) = self.leases.remove(&owner) {
                Self::vacate_in(&mut self.address_use, lease.ip);
            }
        }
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
                Self::vacate_in(&mut self.address_use, old_ip);
                Self::occupy_in(&mut self.address_use, ip);
            }
            None => Self::occupy_in(&mut self.address_use, ip),
            _ => {}
        }
        self.save_static();
        if freed {
            self.leases.shrink_if_sparse();
            self.unsaved = true;
        }
        Ok(())
    }

    pub fn remove_reservation(&mut self, identity: &ClientIdentity) -> bool {
        if let Some((ip, hostname)) = self.reservations.remove(identity) {
            if let Some(name) = hostname {
                self.reserved_names.remove(&name, identity);
            }
            Self::vacate_in(&mut self.address_use, ip);
            shrink_map_if_sparse(&mut self.reservations);
            shrink_map_if_sparse(&mut self.address_use);
            self.save_static();
            true
        } else {
            false
        }
    }

    pub fn reservations(&self) -> Vec<ReservationInfo> {
        let mut out: Vec<ReservationInfo> = self
            .reservations
            .iter()
            .map(|(identity, (ip, h))| ReservationInfo {
                identity: identity.clone(),
                ip: Ipv4Addr::from(*ip),
                hostname: h.clone(),
            })
            .collect();
        out.sort_by_key(|r| u32::from(r.ip));
        out
    }

    /// Lease names become DNS names, so a client cannot take one another client holds or an
    /// operator reserved, nor one that other hosts look up to configure a proxy or a tunnel.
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
        let now = unix_now();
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
        let expiry = lease_expiry(now, self.lease_secs);
        if let Some((offer_ip, _, _)) = self.offers.remove(identity) {
            Self::vacate_in(&mut self.address_use, offer_ip);
        }
        match self.leases.insert(
            identity.clone(),
            Lease {
                mac,
                ip,
                expiry,
                hostname,
            },
        ) {
            Some(old) if old.ip != ip => {
                Self::vacate_in(&mut self.address_use, old.ip);
                Self::occupy_in(&mut self.address_use, ip);
            }
            None => Self::occupy_in(&mut self.address_use, ip),
            _ => {}
        }
        self.next_expiry = self.next_expiry.min(expiry);
        self.unsaved = true;
        true
    }

    /// Whether an address received over HA can belong to this identity.
    fn validate_synced_lease_inner(
        &self,
        identity: &ClientIdentity,
        ip: u32,
    ) -> Result<(), String> {
        match self.reservations.get(identity) {
            Some((reserved, _)) if *reserved != ip => {
                return Err(format!(
                    "Client {} is assigned to IP {}",
                    identity.to_text(),
                    Ipv4Addr::from(*reserved)
                ));
            }
            None if !self.in_dynamic_range(ip) => {
                return Err(format!(
                    "IP {} is outside the DHCP dynamic range",
                    Ipv4Addr::from(ip)
                ));
            }
            _ => {}
        }

        if self.address_used_by_other_inner(identity, ip) {
            return Err(format!(
                "IP {} is already used by another DHCP entry",
                Ipv4Addr::from(ip)
            ));
        }
        Ok(())
    }

    /// Checks a whole HA batch, address ownership and state budget, before applying any of it.
    pub fn validate_synced_batch(
        &mut self,
        entries: impl IntoIterator<Item = (ClientIdentity, u32, u64)>,
    ) -> Result<(), String> {
        let now = unix_now();
        self.cleanup_expired(now);
        let mut projected = self.dynamic_entries();
        for (identity, ip, expiry) in entries {
            if expiry <= now {
                return Err(format!(
                    "The lease for client {} has already expired",
                    identity.to_text()
                ));
            }
            self.validate_synced_lease_inner(&identity, ip)?;

            let lease = self.leases.get(&identity);
            if lease.is_some_and(|existing| existing.ip == ip && existing.expiry >= expiry) {
                continue;
            }
            if lease.is_some() {
                projected =
                    projected.saturating_sub(usize::from(self.offers.contains_key(&identity)));
            } else if !self.offers.contains_key(&identity) {
                if projected >= MAX_STATE_ENTRIES {
                    return Err(format!(
                        "At most {MAX_STATE_ENTRIES} DHCPv4 dynamic entries are allowed"
                    ));
                }
                projected += 1;
            }
        }
        Ok(())
    }

    /// Takes a lease from HA unless a newer one is already held.
    pub fn insert(
        &mut self,
        identity: &ClientIdentity,
        mac: [u8; 6],
        ip: u32,
        expiry_unix: u64,
        hostname: Option<String>,
    ) -> bool {
        if hostname
            .as_deref()
            .is_some_and(|value| !valid_hostname(value))
        {
            return false;
        }
        let now = unix_now();
        self.cleanup_expired(now);
        if expiry_unix <= now {
            return false;
        }
        if self.validate_synced_lease_inner(identity, ip).is_err() {
            return false;
        }
        if let Some(existing) = self.leases.get(identity) {
            if existing.expiry >= expiry_unix && existing.ip == ip {
                return false;
            }
        }
        if !self.leases.contains_key(identity) {
            let removing = usize::from(self.offers.contains_key(identity));
            if !self.admit_dynamic_after_removing(removing) {
                return false;
            }
        }
        if let Some((offer_ip, _, _)) = self.offers.remove(identity) {
            Self::vacate_in(&mut self.address_use, offer_ip);
        }
        match self.leases.insert(
            identity.clone(),
            Lease {
                mac,
                ip,
                expiry: expiry_unix,
                hostname,
            },
        ) {
            Some(old) if old.ip != ip => {
                Self::vacate_in(&mut self.address_use, old.ip);
                Self::occupy_in(&mut self.address_use, ip);
            }
            None => Self::occupy_in(&mut self.address_use, ip),
            _ => {}
        }
        self.next_expiry = self.next_expiry.min(expiry_unix);
        self.unsaved = true;
        true
    }

    /// Removes the lease only when the client holds that address.
    pub fn release(&mut self, identity: &ClientIdentity, ip: u32) {
        if self
            .leases
            .get(identity)
            .is_some_and(|lease| lease.ip == ip)
        {
            if let Some(lease) = self.leases.remove(identity) {
                Self::vacate_in(&mut self.address_use, lease.ip);
                self.leases.shrink_if_sparse();
                shrink_map_if_sparse(&mut self.address_use);
                self.unsaved = true;
            }
        }
    }

    pub fn active(&self) -> usize {
        let now = unix_now();
        self.leases.values().filter(|l| l.expiry > now).count()
    }

    /// Follows every lease change, including across `reconfigure`.
    pub fn names(&self) -> LeaseNameIndex {
        self.leases.names.clone()
    }

    /// Live leases, by address. The dashboard shows them.
    pub fn snapshot(&self) -> Vec<LeaseInfo> {
        let now = unix_now();
        let mut out: Vec<LeaseInfo> = self
            .leases
            .iter()
            .filter(|(_, l)| l.expiry > now)
            .map(|(identity, l)| LeaseInfo {
                identity: identity.clone(),
                mac: l.mac,
                ip: Ipv4Addr::from(l.ip),
                expiry_unix: l.expiry,
                hostname: l.hostname.clone(),
            })
            .collect();
        out.sort_by_key(|i| u32::from(i.ip));
        out
    }

    /// The lease file contents when leases changed since the last call. The caller writes it after
    /// releasing the pool lock and before answering the clients those changes are for.
    pub fn take_save(&mut self) -> Option<crate::atomic_file::StagedWrite> {
        if !std::mem::take(&mut self.unsaved) {
            return None;
        }
        let file = self.persist.as_ref()?;
        Some(file.stage(lease_file_text(&self.leases)))
    }

    /// Writes pending changes while the caller holds the pool.
    pub fn save(&mut self) {
        if let Some(save) = self.take_save() {
            write_leases(&save);
        }
    }

    fn save_static(&self) {
        if let Some(path) = &self.static_persist {
            write_reservations(path, &self.reservations);
        }
    }
}

#[cfg(test)]
mod tests;
