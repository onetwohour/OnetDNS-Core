use onetdns_proto::{Name, Record, RecordType};

use crate::{validate_rrset_in_zone, Dnskey, Ds, Rrsig};

pub fn root_trust_anchors() -> Vec<Ds> {
    const KSK_2017_DIGEST: [u8; 32] = [
        0xe0, 0x6d, 0x44, 0xb8, 0x0b, 0x8f, 0x1d, 0x39, 0xa9, 0x5c, 0x0b, 0x0d, 0x7c, 0x65, 0xd0,
        0x84, 0x58, 0xe8, 0x80, 0x40, 0x9b, 0xbc, 0x68, 0x34, 0x57, 0x10, 0x42, 0x37, 0xc7, 0xf8,
        0xec, 0x8d,
    ];
    const KSK_2024_DIGEST: [u8; 32] = [
        0x68, 0x3d, 0x2d, 0x0a, 0xcb, 0x8c, 0x9b, 0x71, 0x2a, 0x19, 0x48, 0xb2, 0x7f, 0x74, 0x12,
        0x19, 0x29, 0x8d, 0x0a, 0x45, 0x0d, 0x61, 0x2c, 0x48, 0x3a, 0xf4, 0x44, 0xa4, 0xc0, 0xfb,
        0x2b, 0x16,
    ];
    vec![
        Ds {
            key_tag: 20326,
            algorithm: 8,
            digest_type: 2,
            digest: KSK_2017_DIGEST.to_vec(),
        },
        Ds {
            key_tag: 38696,
            algorithm: 8,
            digest_type: 2,
            digest: KSK_2024_DIGEST.to_vec(),
        },
    ]
}

/// RFC 5011 recommends 30 days.
pub const DEFAULT_HOLD_DOWN_SECS: u64 = 30 * 86_400;

/// RFC 5011 asks a trust point at most once an hour.
pub const MIN_REFRESH_SECS: u64 = 3600;

fn rrset_ttl(dnskeys: &[Record]) -> u64 {
    dnskeys
        .iter()
        .map(|record| u64::from(record.ttl.max(1)))
        .min()
        .unwrap_or(MIN_REFRESH_SECS)
}

/// Twice their TTL, and at least two refreshes at RFC 5011's shortest interval.
fn observation_gap(dnskeys: &[Record]) -> u64 {
    rrset_ttl(dnskeys)
        .saturating_mul(2)
        .max(2 * MIN_REFRESH_SECS)
}

/// RFC 5011: half the TTL or half the time the signatures have left, at most 15 days.
pub fn refresh_secs(dnskeys: &[Record], rrsigs: &[Rrsig], now: u64) -> u64 {
    let signed = rrsigs
        .iter()
        .map(|sig| u64::from(sig.expiration).saturating_sub(now))
        .min()
        .unwrap_or(u64::MAX);
    (rrset_ttl(dnskeys).min(signed) / 2).clamp(MIN_REFRESH_SECS, 15 * 86_400)
}

/// RFC 5011: a tenth of the TTL, at most a day.
pub fn retry_secs(dnskeys: &[Record]) -> u64 {
    (rrset_ttl(dnskeys) / 10).clamp(MIN_REFRESH_SECS, 86_400)
}

const STATE_HEADER: &str = "ONETDNS-ANCHOR";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    Valid,

    AddPend { since: u64 },

    Revoked,
}

#[derive(Debug, Clone)]
pub struct ManagedKey {
    pub key: Dnskey,
    pub state: KeyState,
    pub last_seen: u64,
}

#[derive(Debug, Clone)]
pub struct AnchorManager {
    pub zone: Name,
    pub keys: Vec<ManagedKey>,
    pub hold_down_secs: u64,
}

impl AnchorManager {
    pub fn bootstrap(zone: Name, initial: Vec<Dnskey>, now: u64) -> AnchorManager {
        let keys = initial
            .into_iter()
            .map(|key| ManagedKey {
                key,
                state: KeyState::Valid,
                last_seen: now,
            })
            .collect();
        AnchorManager {
            zone,
            keys,
            hold_down_secs: DEFAULT_HOLD_DOWN_SECS,
        }
    }

    fn valid_keys(&self) -> Vec<Dnskey> {
        self.keys
            .iter()
            .filter(|k| k.state == KeyState::Valid)
            .map(|k| k.key.clone())
            .collect()
    }

    pub fn active_ds(&self) -> Vec<Ds> {
        self.keys
            .iter()
            .filter(|k| k.state == KeyState::Valid)
            .filter_map(|k| Ds::from_dnskey(&k.key, &self.zone, 2))
            .collect()
    }

    /// Only a revocation signed by the revoked key itself counts, or one key could remove the rest.
    pub fn update(&mut self, dnskeys: &[Record], rrsigs: &[Rrsig], now: u64) -> bool {
        let valid = self.valid_keys();
        if valid.is_empty() {
            return false;
        }

        if validate_rrset_in_zone(dnskeys, rrsigs, &valid, &self.zone, now as u32).is_err() {
            return false;
        }
        let observed: Vec<Dnskey> = dnskeys.iter().filter_map(Dnskey::from_record).collect();
        let observation_gap = observation_gap(dnskeys);

        for obs in &observed {
            let tag = obs.key_tag();
            if obs.is_revoked() {
                let self_signed = rrsigs.iter().any(|sig| {
                    sig.signer.eq_ignore_case(&self.zone)
                        && crate::rrsig_time_valid_accepting(sig, now as u32, false)
                        && crate::verify_rrsig(dnskeys, sig, obs).is_ok()
                });
                if !self_signed {
                    continue;
                }
                let mut base = obs.clone();
                base.flags &= !0x0080;
                let base_tag = base.key_tag();
                if let Some(k) = self
                    .keys
                    .iter_mut()
                    .find(|k| k.key.key_tag() == base_tag && k.key.public_key == obs.public_key)
                {
                    k.state = KeyState::Revoked;
                    k.last_seen = now;
                }
                continue;
            }
            match self
                .keys
                .iter_mut()
                .find(|k| k.key.key_tag() == tag && k.key.public_key == obs.public_key)
            {
                Some(k) => {
                    let broken = now < k.last_seen || now - k.last_seen > observation_gap;
                    if broken && matches!(k.state, KeyState::AddPend { .. }) {
                        k.state = KeyState::AddPend { since: now };
                    }
                    k.last_seen = now;
                }
                None => {
                    self.keys.push(ManagedKey {
                        key: obs.clone(),
                        state: KeyState::AddPend { since: now },
                        last_seen: now,
                    });
                }
            }
        }

        for k in &mut self.keys {
            if let KeyState::AddPend { since } = k.state {
                if k.last_seen == now && now.saturating_sub(since) >= self.hold_down_secs {
                    k.state = KeyState::Valid;
                }
            }
        }

        let present: Vec<u16> = observed.iter().map(|k| k.key_tag()).collect();
        self.keys.retain(|k| {
            let seen = present.contains(&k.key.key_tag()) || k.last_seen == now;
            match k.state {
                KeyState::Valid => true,
                _ => seen,
            }
        });
        true
    }

    /// The root is a single dot; an empty name would leave its line without a value.
    pub fn serialize(&self) -> String {
        let zone = if self.zone.is_root() {
            ".".to_string()
        } else {
            self.zone.to_ascii_lower()
        };
        let mut out = format!(
            "{STATE_HEADER}\nzone {zone}\nhold_down {}\n",
            self.hold_down_secs
        );
        for k in &self.keys {
            let st = match k.state {
                KeyState::Valid => "valid 0".to_string(),
                KeyState::AddPend { since } => format!("addpend {since}"),
                KeyState::Revoked => "revoked 0".to_string(),
            };
            out.push_str(&format!(
                "key {} {} {} {} {}\n",
                st,
                k.key.flags,
                k.key.algorithm,
                k.last_seen,
                onetdns_core::to_base64(&k.key.public_key)
            ));
        }
        out
    }

    pub fn is_state(text: &str) -> bool {
        text.lines().next() == Some(STATE_HEADER)
    }

    /// Unknown lines are skipped, so a release may add some; a known one that does not fit fails.
    pub fn deserialize(text: &str) -> Option<AnchorManager> {
        let mut lines = text.lines();
        if lines.next()? != STATE_HEADER {
            return None;
        }
        let mut zone = None;
        let mut hold_down_secs = None;
        let mut keys: Vec<ManagedKey> = Vec::new();
        for line in lines {
            let mut values = line.split_whitespace();
            let repeated = match values.next()? {
                "zone" => zone.replace(Name::from_str(values.next()?).ok()?).is_some(),
                "hold_down" => hold_down_secs
                    .replace(values.next()?.parse::<u64>().ok()?)
                    .is_some(),
                "key" => {
                    let key = read_key(&mut values)?;
                    let repeated = keys.iter().any(|existing| {
                        existing.key.key_tag() == key.key.key_tag()
                            && existing.key.public_key == key.key.public_key
                    });
                    keys.push(key);
                    repeated
                }
                _ => continue,
            };
            if repeated || onetdns_core::state_line::options(values, []).is_none() {
                return None;
            }
        }
        if keys.is_empty() {
            return None;
        }
        Some(AnchorManager {
            zone: zone?,
            keys,
            hold_down_secs: hold_down_secs?,
        })
    }
}

fn read_key<'a>(values: &mut impl Iterator<Item = &'a str>) -> Option<ManagedKey> {
    let state = values.next()?;
    let since = values.next()?.parse::<u64>().ok()?;
    let state = match state {
        "valid" if since == 0 => KeyState::Valid,
        "revoked" if since == 0 => KeyState::Revoked,
        "addpend" => KeyState::AddPend { since },
        _ => return None,
    };
    let flags: u16 = values.next()?.parse().ok()?;
    let algorithm: u8 = values.next()?.parse().ok()?;
    let last_seen: u64 = values.next()?.parse().ok()?;
    let public_key = onetdns_core::from_base64(values.next()?)?;
    if public_key.is_empty() {
        return None;
    }
    Some(ManagedKey {
        key: Dnskey {
            flags,
            protocol: 3,
            algorithm,
            public_key,
        },
        state,
        last_seen,
    })
}

pub fn extract_dnskey_rrset(records: &[Record], zone: &Name) -> (Vec<Record>, Vec<Rrsig>) {
    let keys: Vec<Record> = records
        .iter()
        .filter(|r| r.rtype == RecordType::DNSKEY && r.name.eq_ignore_case(zone))
        .cloned()
        .collect();
    let sigs: Vec<Rrsig> = records
        .iter()
        .filter(|r| r.rtype == RecordType(46) && r.name.eq_ignore_case(zone))
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == RecordType::DNSKEY.0)
        .collect();
    (keys, sigs)
}

#[cfg(test)]
#[path = "../tests/unit/anchor.rs"]
mod tests;
