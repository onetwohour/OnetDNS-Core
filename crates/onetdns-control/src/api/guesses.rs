//! Wrong passwords per account, limited as NIST SP 800-63B-4 requires of a password.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::{Arc, Mutex};

use onetdns_core::json::{self, Json};
use onetdns_core::{from_lower_hex_array, push_hex, MutexExt};

use super::auth::MAX_USER_SESSIONS;

/// NIST SP 800-63B-4's limit on wrong attempts in a row with one authenticator.
const MAX_FAILURES: u8 = 100;
/// Names that are not accounts are counted like accounts, so the answers do not tell which names
/// exist. Evicting one takes trying as many other names as an account allows wrong passwords.
const MAX_STRANGERS: usize = MAX_FAILURES as usize;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Turn {
    /// The attempt may check the password, and counts as wrong until `PasswordGuesses::succeeded`.
    Go,
    /// This network may make no more attempts against the password.
    Locked,
}

#[derive(Clone, Default)]
/// Survives config generations, as sessions do.
pub struct PasswordGuesses(Arc<Mutex<Tables>>);

#[derive(Default)]
struct Tables {
    /// By name digest, with the digest of the password the failures were counted against.
    accounts: HashMap<[u8; 32], ([u8; 32], Tally)>,
    strangers: HashMap<[u8; 32], Tally>,
}

#[derive(Default)]
struct Tally {
    /// Wrong passwords in a row, from any network.
    failures: u8,
    /// Networks the account signed in from, least recent first.
    known: Vec<[u8; 32]>,
}

impl PasswordGuesses {
    /// `password` is the digest of the account's stored password, `None` for a name that is not an
    /// account. Counting the attempt before the check keeps attempts made at once within the
    /// limit.
    pub(super) fn claim(
        &self,
        name: &[u8; 32],
        password: Option<&[u8; 32]>,
        network: &[u8; 32],
    ) -> Turn {
        let mut tables = self.0.lock_recover();
        let tally = match password {
            Some(password) => tables.account(name, password),
            None => tables.stranger(name),
        };
        tally.claim(network)
    }

    pub(super) fn succeeded(&self, name: &[u8; 32], password: &[u8; 32], network: &[u8; 32]) {
        self.0
            .lock_recover()
            .account(name, password)
            .succeeded(network);
    }

    pub(super) fn retain_accounts(&self, names: &[[u8; 32]]) {
        self.0
            .lock_recover()
            .accounts
            .retain(|name, _| names.contains(name));
    }

    /// For a successor process: `{"accounts":[{"name","password",tally}],"strangers":[{"name",
    /// tally}]}`, a tally being `"failures"` and `"networks":[{"network"}]`. A reader ignores keys
    /// it does not know, so a later release can add some.
    pub(super) fn export(&self) -> Vec<u8> {
        let tables = self.0.lock_recover();
        let mut out = String::from("{\"accounts\":[");
        for (index, (name, (password, tally))) in tables.accounts.iter().enumerate() {
            out.push_str(if index == 0 { "{" } else { ",{" });
            push_digest(&mut out, "name", name);
            out.push(',');
            push_digest(&mut out, "password", password);
            out.push(',');
            tally.push_json(&mut out);
        }
        out.push_str("],\"strangers\":[");
        for (index, (name, tally)) in tables.strangers.iter().enumerate() {
            out.push_str(if index == 0 { "{" } else { ",{" });
            push_digest(&mut out, "name", name);
            out.push(',');
            tally.push_json(&mut out);
        }
        out.push_str("]}");
        out.into_bytes()
    }

    /// Takes the tallies a predecessor exported for the names this process has not counted. A
    /// malformed value rejects the whole state.
    pub(super) fn adopt(&self, state: &[u8]) -> Result<(), String> {
        let handed = Tables::decode(state)?;
        let mut tables = self.0.lock_recover();
        for (name, account) in handed.accounts {
            tables.accounts.entry(name).or_insert(account);
        }
        for (name, tally) in handed.strangers {
            if tables.strangers.len() >= MAX_STRANGERS {
                break;
            }
            tables.strangers.entry(name).or_insert(tally);
        }
        Ok(())
    }
}

impl Tables {
    /// A replaced password starts over.
    fn account(&mut self, name: &[u8; 32], password: &[u8; 32]) -> &mut Tally {
        let (counted, tally) = self
            .accounts
            .entry(*name)
            .or_insert_with(|| (*password, Tally::default()));
        if *counted != *password {
            *counted = *password;
            *tally = Tally::default();
        }
        tally
    }

    /// When full, the name with the fewest failures goes, so one pushed toward the limit stays.
    fn stranger(&mut self, name: &[u8; 32]) -> &mut Tally {
        if !self.strangers.contains_key(name) && self.strangers.len() >= MAX_STRANGERS {
            let weakest = self
                .strangers
                .iter()
                .min_by_key(|(_, tally)| tally.failures)
                .map(|(name, _)| *name);
            if let Some(weakest) = weakest {
                self.strangers.remove(&weakest);
            }
        }
        self.strangers.entry(*name).or_default()
    }

    fn decode(state: &[u8]) -> Result<Tables, String> {
        let text = std::str::from_utf8(state).map_err(|_| "The state is not valid text")?;
        let top = json::parse(text)?;
        let list = |key: &str| {
            top.get(key)
                .and_then(Json::as_array)
                .ok_or_else(|| format!("{key} must be an array"))
        };
        let mut tables = Tables::default();
        for (index, entry) in list("accounts")?.iter().enumerate() {
            let fail = |error: String| format!("accounts[{index}]: {error}");
            let name = digest(entry, "name").map_err(fail)?;
            let password = digest(entry, "password").map_err(fail)?;
            let tally = Tally::from_json(entry).map_err(fail)?;
            tables.accounts.insert(name, (password, tally));
        }
        let strangers = list("strangers")?;
        if strangers.len() > MAX_STRANGERS {
            return Err(format!("More than {MAX_STRANGERS} strangers"));
        }
        for (index, entry) in strangers.iter().enumerate() {
            let fail = |error: String| format!("strangers[{index}]: {error}");
            let name = digest(entry, "name").map_err(fail)?;
            let tally = Tally::from_json(entry).map_err(fail)?;
            tables.strangers.insert(name, tally);
        }
        Ok(tables)
    }
}

/// `"key":"<64 lowercase hex digits>"`
fn push_digest(out: &mut String, key: &str, digest: &[u8; 32]) {
    let _ = write!(out, "\"{key}\":\"");
    push_hex(out, digest);
    out.push('"');
}

fn digest(value: &Json, key: &str) -> Result<[u8; 32], String> {
    value
        .get(key)
        .and_then(Json::as_str)
        .and_then(from_lower_hex_array)
        .ok_or_else(|| format!("{key} must be 64 lowercase hex digits"))
}

impl Tally {
    /// Only a network the account signed in from may make the last attempt.
    fn claim(&mut self, network: &[u8; 32]) -> Turn {
        let limit = if self.known.contains(network) {
            MAX_FAILURES
        } else {
            MAX_FAILURES - 1
        };
        if self.failures >= limit {
            return Turn::Locked;
        }
        self.failures += 1;
        Turn::Go
    }

    fn succeeded(&mut self, network: &[u8; 32]) {
        self.failures = 0;
        self.known.retain(|known| known != network);
        // As many as the account may hold sessions, so the places it is signed in from stay known.
        if self.known.len() >= MAX_USER_SESSIONS {
            self.known.remove(0);
        }
        self.known.push(*network);
    }

    /// The tally's keys, then the end of the object they are in.
    fn push_json(&self, out: &mut String) {
        let _ = write!(out, "\"failures\":{},\"networks\":[", self.failures);
        for (index, network) in self.known.iter().enumerate() {
            out.push_str(if index == 0 { "{" } else { ",{" });
            push_digest(out, "network", network);
            out.push('}');
        }
        out.push_str("]}");
    }

    fn from_json(value: &Json) -> Result<Tally, String> {
        let failures = value
            .get("failures")
            .and_then(Json::as_u64)
            .and_then(|failures| u8::try_from(failures).ok())
            .filter(|failures| *failures <= MAX_FAILURES)
            .ok_or_else(|| format!("failures must be an integer from 0 to {MAX_FAILURES}"))?;
        let networks = value
            .get("networks")
            .and_then(Json::as_array)
            .ok_or("networks must be an array")?;
        if networks.len() > MAX_USER_SESSIONS {
            return Err(format!("More than {MAX_USER_SESSIONS} networks"));
        }
        let known = networks
            .iter()
            .map(|network| digest(network, "network"))
            .collect::<Result<_, String>>()?;
        Ok(Tally { failures, known })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/guesses.rs"]
mod tests;
