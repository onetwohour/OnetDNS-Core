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

    /// Through the lookup a claim makes, so a replaced password reads as starting over.
    #[cfg(test)]
    pub(super) fn failures(&self, name: &[u8; 32], password: &[u8; 32]) -> u8 {
        self.0.lock_recover().account(name, password).failures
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
mod tests {
    use super::*;

    const ALICE: [u8; 32] = [0xa1; 32];
    const PASSWORD: [u8; 32] = [0xb2; 32];
    const HOME: [u8; 32] = [0xc3; 32];
    const ELSEWHERE: [u8; 32] = [0xd4; 32];

    fn claim(guesses: &PasswordGuesses, network: &[u8; 32]) -> Turn {
        guesses.claim(&ALICE, Some(&PASSWORD), network)
    }

    fn fail(guesses: &PasswordGuesses, network: &[u8; 32], count: u8) {
        for _ in 0..count {
            assert_eq!(claim(guesses, network), Turn::Go, "한도 전에 잠겼습니다");
        }
    }

    fn sign_in(guesses: &PasswordGuesses, network: &[u8; 32]) {
        assert_eq!(claim(guesses, network), Turn::Go);
        guesses.succeeded(&ALICE, &PASSWORD, network);
    }

    #[test]
    fn a_hundred_wrong_passwords_in_a_row_lock_the_password_until_it_is_replaced() {
        let guesses = PasswordGuesses::default();
        sign_in(&guesses, &HOME);
        fail(&guesses, &HOME, MAX_FAILURES);
        assert_eq!(claim(&guesses, &HOME), Turn::Locked);
        assert_eq!(claim(&guesses, &ELSEWHERE), Turn::Locked);
        assert_eq!(
            guesses.claim(&ALICE, Some(&[0xe5; 32]), &ELSEWHERE),
            Turn::Go,
            "새 비밀번호는 실패를 처음부터 세야 합니다"
        );
    }

    #[test]
    fn only_a_network_that_signed_in_makes_the_last_attempt() {
        let guesses = PasswordGuesses::default();
        sign_in(&guesses, &HOME);
        fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
        assert_eq!(
            claim(&guesses, &ELSEWHERE),
            Turn::Locked,
            "로그인한 적 없는 네트워크가 마지막 시도를 했습니다"
        );
        assert_eq!(
            claim(&guesses, &HOME),
            Turn::Go,
            "다른 곳의 실패 때문에 로그인한 적 있는 네트워크가 막혔습니다"
        );
        assert_eq!(
            claim(&guesses, &HOME),
            Turn::Locked,
            "로그인한 적 있는 네트워크의 실패도 같은 한도로 세야 합니다"
        );
    }

    #[test]
    fn a_correct_password_forgets_the_wrong_ones() {
        let guesses = PasswordGuesses::default();
        sign_in(&guesses, &HOME);
        fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
        sign_in(&guesses, &HOME);
        fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
    }

    #[test]
    fn a_name_that_is_not_an_account_answers_like_one() {
        let account = PasswordGuesses::default();
        sign_in(&account, &HOME);
        let stranger = PasswordGuesses::default();
        for _ in 0..=MAX_FAILURES {
            assert_eq!(
                stranger.claim(&ALICE, None, &ELSEWHERE),
                claim(&account, &ELSEWHERE),
                "계정이 없는 이름도 계정과 같은 답을 받아야 합니다"
            );
        }
    }

    #[test]
    fn invented_names_stay_bounded_and_the_most_tried_one_stays() {
        let guesses = PasswordGuesses::default();
        let target = [0xff; 32];
        for _ in 0..2 {
            assert_eq!(guesses.claim(&target, None, &ELSEWHERE), Turn::Go);
        }
        for i in 0..2 * MAX_STRANGERS as u64 {
            let mut name = [0; 32];
            name[..8].copy_from_slice(&i.to_le_bytes());
            assert_eq!(guesses.claim(&name, None, &ELSEWHERE), Turn::Go);
        }
        let tables = guesses.0.lock_recover();
        assert_eq!(tables.strangers.len(), MAX_STRANGERS);
        assert_eq!(
            tables.strangers[&target].failures, 2,
            "실패가 많은 이름이 지어낸 이름에 밀려났습니다"
        );
    }

    #[test]
    fn handed_over_guesses_keep_the_lock_the_count_and_the_networks() {
        const BOB: [u8; 32] = [0xb0; 32];
        const STRANGER: [u8; 32] = [0xee; 32];
        let before = PasswordGuesses::default();
        sign_in(&before, &HOME);
        fail(&before, &ELSEWHERE, MAX_FAILURES - 1);
        before.0.lock_recover().account(&BOB, &PASSWORD).failures = MAX_FAILURES;
        assert_eq!(before.claim(&STRANGER, None, &ELSEWHERE), Turn::Go);

        let after = PasswordGuesses::default();
        after.adopt(&before.export()).unwrap();
        assert_eq!(
            claim(&after, &ELSEWHERE),
            Turn::Locked,
            "넘겨받은 실패 횟수에 이어서 세야 합니다"
        );
        assert_eq!(
            claim(&after, &HOME),
            Turn::Go,
            "로그인한 적 있는 네트워크도 넘겨받아야 합니다"
        );
        assert_eq!(
            after.claim(&BOB, Some(&PASSWORD), &HOME),
            Turn::Locked,
            "잠긴 비밀번호는 프로세스가 바뀌어도 잠겨 있어야 합니다"
        );
        assert_eq!(
            after.0.lock_recover().strangers[&STRANGER].failures,
            1,
            "계정이 없는 이름의 기록도 넘겨받아야 합니다"
        );
    }

    #[test]
    fn a_handed_over_state_that_deviates_is_rejected_whole() {
        let account = |failures: u8| {
            let mut out = String::from("{");
            push_digest(&mut out, "name", &ALICE);
            out.push(',');
            push_digest(&mut out, "password", &PASSWORD);
            let _ = write!(out, ",\"failures\":{failures},\"networks\":[]}}");
            out
        };
        let state = |accounts: &[String]| {
            format!("{{\"accounts\":[{}],\"strangers\":[]}}", accounts.join(","))
        };
        let guesses = PasswordGuesses::default();
        for (deviation, state) in [
            (
                "실패 횟수가 한도를 넘음",
                state(&[account(MAX_FAILURES + 1)]),
            ),
            (
                "두 번째 항목만 어긋남",
                state(&[account(1), account(1).replace("a1", "A1")]),
            ),
            (
                "계정이 없는 이름이 너무 많음",
                format!(
                    "{{\"accounts\":[],\"strangers\":[{}]}}",
                    vec![account(1).replace(",\"password\"", ",\"p\""); MAX_STRANGERS + 1]
                        .join(",")
                ),
            ),
        ] {
            assert!(guesses.adopt(state.as_bytes()).is_err(), "{deviation}");
        }
        assert!(
            guesses.0.lock_recover().accounts.is_empty(),
            "거절한 상태의 일부를 들였습니다"
        );
        let extended = account(1).replace("\"networks\"", "\"later\":true,\"networks\"");
        guesses.adopt(state(&[extended]).as_bytes()).unwrap();
        assert_eq!(
            guesses.failures(&ALICE, &PASSWORD),
            1,
            "나중 릴리스가 더한 키는 건너뛰고 나머지를 읽어야 합니다"
        );
    }

    #[test]
    fn an_account_remembers_as_many_networks_as_it_may_hold_sessions() {
        let guesses = PasswordGuesses::default();
        for n in 0..=MAX_USER_SESSIONS as u8 {
            sign_in(&guesses, &[n; 32]);
        }
        fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
        assert_eq!(
            claim(&guesses, &[0; 32]),
            Turn::Locked,
            "가장 오래 전에 로그인한 네트워크를 잊어야 합니다"
        );
        assert_eq!(
            claim(&guesses, &[MAX_USER_SESSIONS as u8; 32]),
            Turn::Go,
            "최근에 로그인한 네트워크는 기억해야 합니다"
        );
    }
}
