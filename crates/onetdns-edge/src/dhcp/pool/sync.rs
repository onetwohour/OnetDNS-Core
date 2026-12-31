use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use onetdns_core::Clocks;

use super::{End, Lease, LeasePool};
use crate::dhcp::message::ClientIdentity;

pub struct Binding {
    pub identity: ClientIdentity,
    /// Unix millisecond.
    pub changed: u64,
    /// Unix second.
    pub expiry: u64,
    pub held: Option<Held>,
}

pub struct Held {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
}

/// On a tie the lease wins: keeping an address too long is safe, freeing it early is not.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Version<'a> {
    changed: u64,
    unstamped_expiry: u64,
    held: Option<(u32, [u8; 6], Option<&'a str>)>,
    identity: &'a ClientIdentity,
}

impl<'a> Version<'a> {
    fn new(
        identity: &'a ClientIdentity,
        changed: u64,
        expiry: u64,
        lease: Option<&'a Lease>,
    ) -> Self {
        Version {
            changed,
            unstamped_expiry: if changed == 0 { expiry } else { 0 },
            held: lease.map(|lease| (lease.ip, lease.mac, lease.hostname.as_deref())),
            identity,
        }
    }

    fn of_lease(identity: &'a ClientIdentity, lease: &'a Lease) -> Self {
        Self::new(identity, lease.changed, lease.expiry, Some(lease))
    }
}

fn distinct(batch: &[Binding]) -> Result<(), String> {
    let mut clients = HashSet::with_capacity(batch.len());
    let mut addresses = HashSet::with_capacity(batch.len());
    for binding in batch {
        if !clients.insert(&binding.identity) {
            let client = binding.identity.to_text();
            return Err(format!("Client {client} is repeated in the batch"));
        }
        if let Some(held) = &binding.held {
            if !addresses.insert(held.ip) {
                return Err(format!("IP {} is repeated in the batch", held.ip));
            }
        }
    }
    Ok(())
}

struct Claim {
    identity: ClientIdentity,
    changed: u64,
    /// Uptime second.
    expiry: u64,
    lease: Option<Lease>,
}

impl Claim {
    fn version(&self) -> Version<'_> {
        Version::new(
            &self.identity,
            self.changed,
            self.expiry,
            self.lease.as_ref(),
        )
    }
}

#[derive(Default)]
struct Contest {
    lost: Vec<usize>,
    ended: Vec<(ClientIdentity, End)>,
    withdrawn: Vec<ClientIdentity>,
}

impl LeasePool {
    /// Only what the settings give, since a peer refuses a batch with anything else.
    pub fn peer_snapshot(&self) -> Vec<Binding> {
        let clocks = Clocks::now();
        let leases = self
            .leases
            .iter()
            .filter(|(identity, lease)| {
                lease.expiry > clocks.uptime && self.gives(identity, lease.ip)
            })
            .map(|(identity, lease)| Binding {
                identity: identity.clone(),
                changed: lease.changed,
                expiry: clocks.wall_of(lease.expiry),
                held: Some(Held {
                    mac: lease.mac,
                    ip: Ipv4Addr::from(lease.ip),
                    hostname: lease.hostname.clone(),
                }),
            });
        let ended = self
            .leases
            .ended
            .iter()
            .filter(|(_, end)| end.until > clocks.uptime)
            .map(|(identity, end)| Binding {
                identity: identity.clone(),
                changed: end.changed,
                expiry: clocks.wall_of(end.until),
                held: None,
            });
        leases.chain(ended).collect()
    }

    pub fn merge(&mut self, batch: Vec<Binding>) -> Result<usize, String> {
        distinct(&batch)?;
        self.share();
        let clocks = Clocks::now();
        self.cleanup_expired(clocks.uptime);
        let mut claims = self.claims(batch, clocks)?;
        let contest = self.contest(&claims)?;
        for &index in &contest.lost {
            let claim = &mut claims[index];
            claim.lease = None;
            claim.changed = claim.changed.saturating_add(1);
        }
        self.admit(&claims, &contest)?;
        Ok(self.apply(claims, contest))
    }

    fn claims(&self, batch: Vec<Binding>, clocks: Clocks) -> Result<Vec<Claim>, String> {
        let mut claims = Vec::new();
        for binding in batch {
            let expiry = clocks.uptime_of(binding.expiry);
            if expiry <= clocks.uptime {
                continue;
            }
            let lease = binding.held.map(|held| Lease {
                mac: held.mac,
                ip: u32::from(held.ip),
                expiry,
                hostname: held.hostname,
                changed: binding.changed,
            });
            if let Some(lease) = &lease {
                if !self.gives(&binding.identity, lease.ip) {
                    return Err(self.not_given(&binding.identity, lease.ip));
                }
            }
            let claim = Claim {
                identity: binding.identity,
                changed: binding.changed,
                expiry,
                lease,
            };
            if self
                .version_of(&claim.identity)
                .is_none_or(|held| claim.version() > held)
            {
                claims.push(claim);
            }
        }
        Ok(claims)
    }

    fn version_of<'a>(&'a self, identity: &'a ClientIdentity) -> Option<Version<'a>> {
        if let Some(lease) = self.leases.get(identity) {
            return Some(Version::of_lease(identity, lease));
        }
        let end = self.leases.ended.get(identity)?;
        Some(Version::new(identity, end.changed, end.until, None))
    }

    fn not_given(&self, identity: &ClientIdentity, ip: u32) -> String {
        match self.reservations.get(identity) {
            Some((reserved, _)) => format!(
                "Client {} is assigned to IP {}",
                identity.to_text(),
                Ipv4Addr::from(*reserved)
            ),
            None => format!(
                "IP {} is outside the DHCP dynamic range",
                Ipv4Addr::from(ip)
            ),
        }
    }

    fn contest(&self, claims: &[Claim]) -> Result<Contest, String> {
        let moving: HashSet<&ClientIdentity> = claims.iter().map(|claim| &claim.identity).collect();
        let mut leaving: HashMap<u32, u32> = HashMap::new();
        for claim in claims {
            if let Some(lease) = self.leases.get(&claim.identity) {
                *leaving.entry(lease.ip).or_default() += 1;
            }
        }
        // References that settle nothing: the claim's own, moved leases, and declined holds.
        let mut used: HashMap<u32, (usize, u32)> = HashMap::new();
        for (index, claim) in claims.iter().enumerate() {
            let Some(ip) = claim.lease.as_ref().map(|lease| lease.ip) else {
                continue;
            };
            let own_leaving = self
                .leases
                .get(&claim.identity)
                .is_some_and(|lease| lease.ip == ip);
            let others_leaving = leaving
                .get(&ip)
                .map_or(0, |count| count - u32::from(own_leaving));
            let kept = self
                .own_address_references(&claim.identity, ip)
                .saturating_add(others_leaving)
                .saturating_add(u32::from(self.declined.contains_key(&ip)));
            if self.address_use.references(ip) > kept {
                used.insert(ip, (index, kept));
            }
        }
        let mut contest = Contest::default();
        if used.is_empty() {
            return Ok(contest);
        }
        let mut holders: HashMap<u32, (&ClientIdentity, &Lease)> = HashMap::new();
        for (identity, lease) in self.leases.iter() {
            if used.contains_key(&lease.ip) && !moving.contains(identity) {
                holders.insert(lease.ip, (identity, lease));
            }
        }
        let mut offered: HashMap<u32, Vec<&ClientIdentity>> = HashMap::new();
        for (identity, (ip, _, _)) in &self.offers {
            if used
                .get(ip)
                .is_some_and(|&(index, _)| claims[index].identity != *identity)
            {
                offered.entry(*ip).or_default().push(identity);
            }
        }
        for (&ip, &(index, kept)) in &used {
            let claim = &claims[index];
            let holder = holders.get(&ip);
            let offers = offered.remove(&ip).unwrap_or_default();
            let settled = kept
                .saturating_add(u32::from(holder.is_some()))
                .saturating_add(u32::try_from(offers.len()).unwrap_or(u32::MAX));
            if self.address_use.references(ip) > settled {
                return Err(format!(
                    "IP {} is assigned to another client or used by this server",
                    Ipv4Addr::from(ip)
                ));
            }
            match holder {
                Some((identity, lease)) if Version::of_lease(identity, lease) > claim.version() => {
                    contest.lost.push(index);
                    continue;
                }
                Some((identity, lease)) => contest.ended.push((
                    (*identity).clone(),
                    End {
                        changed: lease.changed.saturating_add(1),
                        until: lease.expiry,
                    },
                )),
                None => {}
            }
            contest.withdrawn.extend(offers.into_iter().cloned());
        }
        Ok(contest)
    }

    fn admit(&self, claims: &[Claim], contest: &Contest) -> Result<(), String> {
        let mut withdrawn: HashSet<&ClientIdentity> = contest.withdrawn.iter().collect();
        let mut leases = self.leases.len().saturating_sub(contest.ended.len());
        for claim in claims {
            let held = self.leases.contains_key(&claim.identity);
            if claim.lease.is_none() {
                leases = leases.saturating_sub(usize::from(held));
                continue;
            }
            leases = leases.saturating_add(usize::from(!held));
            if self.offers.contains_key(&claim.identity) {
                withdrawn.insert(&claim.identity);
            }
        }
        let after = leases
            .saturating_add(self.offers.len().saturating_sub(withdrawn.len()))
            .saturating_add(self.declined.len());
        if after > self.dynamic_entries() && after > self.cap {
            return Err(format!(
                "At most {} DHCPv4 dynamic entries fit in this server's share of memory",
                self.cap
            ));
        }
        Ok(())
    }

    fn apply(&mut self, claims: Vec<Claim>, contest: Contest) -> usize {
        for (identity, end) in contest.ended {
            if let Some(lease) = self.leases.end(&identity, end) {
                self.address_use.vacate(lease.ip);
                onetdns_core::warn!(event = "dhcp4.lease_superseded", identity = %identity.to_text(), ip = %Ipv4Addr::from(lease.ip), "A peer gave the address of this DHCP lease to another client later; ending the lease");
            }
            self.next_expiry = self.next_expiry.min(end.until);
        }
        for identity in contest.withdrawn {
            if let Some((ip, _, _)) = self.offers.remove(&identity) {
                self.address_use.vacate(ip);
            }
        }
        let taken = claims.len();
        for claim in claims {
            match claim.lease {
                Some(lease) => self.hold(&claim.identity, lease),
                None => {
                    if let Some(lease) = self.leases.remove(&claim.identity) {
                        self.address_use.vacate(lease.ip);
                    }
                    let end = End {
                        changed: claim.changed,
                        until: claim.expiry,
                    };
                    self.leases.ended.note(claim.identity, end);
                    self.next_expiry = self.next_expiry.min(end.until);
                }
            }
        }
        self.fit_records();
        taken
    }
}
