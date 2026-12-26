//! ZSK rollover phases: publish the new key so validators see it, sign with it, then drop the old
//! key, waiting between each step. Skipping a wait fails validation in between: a validator with
//! only the old key cached cannot check the new signatures.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Stable,
    /// The new key is published; waiting for it to reach validators.
    Publish,
    /// Signing with the new key; the old one stays published.
    Activate,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Stable => "stable",
            Phase::Publish => "publish",
            Phase::Activate => "activate",
        }
    }
    fn from_str(s: &str) -> Option<Phase> {
        match s {
            "stable" => Some(Phase::Stable),
            "publish" => Some(Phase::Publish),
            "activate" => Some(Phase::Activate),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RollTiming {
    /// How often a roll starts.
    pub interval: u64,

    /// Too short breaks validation.
    pub publish_wait: u64,

    /// Wait after the switch before the old key is removed.
    pub activate_wait: u64,
}

impl RollTiming {
    /// 0 disables rollover. Validators cache the DNSKEY set for `dnskey_ttl` and signatures for up
    /// to the zone's `max_ttl`, so however short the period, the new key stays published that long
    /// before signing and the old one that long after.
    pub fn new(interval: u64, dnskey_ttl: u32, max_ttl: u32) -> Self {
        RollTiming {
            interval,
            publish_wait: (interval / 24).max(u64::from(dnskey_ttl)).max(1),
            activate_wait: (interval / 12).max(u64::from(max_ttl)).max(1),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollState {
    pub phase: Phase,
    pub since: u64,
}

impl RollState {
    pub fn stable(now: u64) -> Self {
        RollState {
            phase: Phase::Stable,
            since: now,
        }
    }

    /// A `name value` line each. A reader skips names it does not know, so a release adds values
    /// without changing what earlier ones read.
    pub fn serialize(&self) -> String {
        format!("phase {}\nsince {}\n", self.phase.as_str(), self.since)
    }

    /// None when a known value is missing, repeated, or does not read.
    pub fn parse(s: &str) -> Option<RollState> {
        let (mut phase, mut since) = (None, None);
        for line in s.lines() {
            let (name, value) = line.split_once(' ')?;
            let repeated = match name {
                "phase" => phase.replace(Phase::from_str(value)?).is_some(),
                "since" if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) => {
                    since.replace(value.parse::<u64>().ok()?).is_some()
                }
                "since" => return None,
                _ => false,
            };
            if repeated {
                return None;
            }
        }
        Some(RollState {
            phase: phase?,
            since: since?,
        })
    }
}

/// None while the current phase is still waiting; the caller asks again next cycle.
pub fn advance(state: RollState, now: u64, t: RollTiming) -> Option<RollState> {
    if t.interval == 0 {
        return None;
    }
    let elapsed = now.saturating_sub(state.since);
    let due = match state.phase {
        Phase::Stable => t.interval,
        Phase::Publish => t.publish_wait,
        Phase::Activate => t.activate_wait,
    };
    if elapsed < due {
        return None;
    }
    let next = match state.phase {
        Phase::Stable => Phase::Publish,
        Phase::Publish => Phase::Activate,
        Phase::Activate => Phase::Stable,
    };
    Some(RollState {
        phase: next,
        since: now,
    })
}

pub fn next_path(active: &Path) -> PathBuf {
    with_ext(active, "next")
}
/// Holds the old key while it must stay published.
pub fn prev_path(active: &Path) -> PathBuf {
    with_ext(active, "prev")
}
pub fn state_path(active: &Path) -> PathBuf {
    with_ext(active, "roll")
}

/// Puts the active key back when a promotion stopped between its two moves: the active key in the
/// `.prev` slot, the `.next` one not yet moved in, and the saved state still at publish, so the
/// roll resumes from there. True when it put the key back.
pub fn recover_promotion(active: &Path) -> std::io::Result<bool> {
    let missing = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    };
    let prev = prev_path(active);
    if !missing(active)? || missing(&prev)? || missing(&next_path(active))? {
        return Ok(false);
    }
    let saved = match onetdns_core::fs::read_text_limited(
        &state_path(active),
        crate::LOCAL_STATE_MAX_BYTES,
    ) {
        Ok(text) => RollState::parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if saved.map(|state| state.phase) != Some(Phase::Publish) {
        return Ok(false);
    }
    crate::atomic_file::replace_file(&prev, active)?;
    Ok(true)
}

fn with_ext(p: &Path, ext: &str) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrips() {
        let s = RollState {
            phase: Phase::Activate,
            since: 1_700_000_000,
        };
        let parsed = RollState::parse(&s.serialize()).unwrap();
        assert_eq!(parsed, s);
        assert_eq!(
            RollState::parse("later 1\nphase stable\nsince 1\n"),
            Some(RollState {
                phase: Phase::Stable,
                since: 1
            })
        );
        for broken in [
            "garbage",
            "phase stable\n",
            "phase stable\nsince 1\nsince 2\n",
            "phase retire\nsince 1\n",
            "phase stable\nsince +1\n",
        ] {
            assert!(RollState::parse(broken).is_none(), "{broken}");
        }
    }

    #[test]
    fn disabled_when_interval_zero() {
        let t = RollTiming::new(0, 3_600, 86_400);
        assert!(advance(RollState::stable(0), 1_000_000, t).is_none());
    }

    #[test]
    fn full_cycle_advances_in_order() {
        let t = RollTiming {
            interval: 1000,
            publish_wait: 100,
            activate_wait: 200,
        };
        let mut st = RollState::stable(0);

        assert!(advance(st, 999, t).is_none());

        st = advance(st, 1000, t).unwrap();
        assert_eq!(st.phase, Phase::Publish);
        assert_eq!(st.since, 1000);

        assert!(advance(st, 1099, t).is_none());

        st = advance(st, 1100, t).unwrap();
        assert_eq!(st.phase, Phase::Activate);

        assert!(advance(st, 1299, t).is_none());
        st = advance(st, 1300, t).unwrap();
        assert_eq!(st.phase, Phase::Stable);
    }

    #[test]
    /// Key file paths are distinct.
    fn path_slots() {
        let p = Path::new("/etc/onetdns/example.com.zone.key");
        assert_eq!(
            next_path(p),
            Path::new("/etc/onetdns/example.com.zone.key.next")
        );
        assert_eq!(
            prev_path(p),
            Path::new("/etc/onetdns/example.com.zone.key.prev")
        );
        assert_eq!(
            state_path(p),
            Path::new("/etc/onetdns/example.com.zone.key.roll")
        );
    }

    #[test]
    fn waits_scale_with_a_long_period() {
        let t = RollTiming::new(30 * 86_400, 3_600, 86_400);
        assert_eq!(t.publish_wait, 30 * 86_400 / 24);
        assert_eq!(t.activate_wait, 30 * 86_400 / 12);
    }

    #[test]
    /// A short period must not end a wait before validators drop what they cached.
    fn waits_outlast_cached_keys_and_signatures() {
        let t = RollTiming::new(60, 3_600, 86_400);
        assert_eq!(t.publish_wait, 3_600);
        assert_eq!(t.activate_wait, 86_400);
    }
}
