//! Wrong passwords per account, limited as NIST SP 800-63B-4 requires of a password.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::{Arc, Mutex};

use onetdns_core::json::{self, Json};
use onetdns_core::{from_lower_hex_array, push_hex, MutexExt};

use super::auth::MAX_USER_SESSIONS;

/// NIST SP 800-63B-4's limit on wrong attempts in a row with one authenticator.
const MAX_FAILURES: u8 = 100;
/// NIST SP 800-63B-4's example of a wait that grows as the account nears the limit.
const FIRST_WAIT_MS: u64 = 30 * 1000;
const LAST_WAIT_MS: u64 = 60 * 60 * 1000;
/// Names that are not accounts are counted like accounts, so the answers do not tell which names
/// exist. Evicting one takes trying as many other names as an account allows wrong passwords.
const MAX_STRANGERS: usize = MAX_FAILURES as usize;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Turn {
    /// The attempt may check the password, and counts as wrong until `PasswordGuesses::succeeded`.
    Go,
    /// Seconds until this network may try again.
    Wait(u64),
    /// The password reached the limit; only a new one signs in.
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
    /// When networks the account never signed in from may try again.
    others_until: u64,
    /// Networks the account signed in from, least recent first, each with its own wait.
    known: Vec<([u8; 32], u64)>,
}

impl PasswordGuesses {
    /// `password` is the digest of the account's stored password, `None` for a name that is not an
    /// account. Counting the attempt before the check keeps attempts made at once from sharing a
    /// wait.
    pub(super) fn claim(
        &self,
        name: &[u8; 32],
        password: Option<&[u8; 32]>,
        network: &[u8; 32],
        now: u64,
    ) -> Turn {
        let mut tables = self.0.lock_recover();
        let tally = match password {
            Some(password) => tables.account(name, password),
            None => tables.stranger(name),
        };
        tally.claim(network, now)
    }

    /// Forgets the account's wrong passwords, as NIST SP 800-63B-4 advises after a success.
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
    /// tally}]}`, a tally being `"failures"`, `"wait_ms"` and `"networks":[{"network","wait_ms"}]`.
    /// Waits are the time left, so the two processes need not share a clock. A reader ignores keys
    /// it does not know, so a later release can add some.
    pub(super) fn export(&self, now: u64) -> Vec<u8> {
        let tables = self.0.lock_recover();
        let mut out = String::from("{\"accounts\":[");
        for (index, (name, (password, tally))) in tables.accounts.iter().enumerate() {
            out.push_str(if index == 0 { "{" } else { ",{" });
            push_digest(&mut out, "name", name);
            push_digest(&mut out, "password", password);
            tally.push_json(&mut out, now);
        }
        out.push_str("],\"strangers\":[");
        for (index, (name, tally)) in tables.strangers.iter().enumerate() {
            out.push_str(if index == 0 { "{" } else { ",{" });
            push_digest(&mut out, "name", name);
            tally.push_json(&mut out, now);
        }
        out.push_str("]}");
        out.into_bytes()
    }

    /// Takes the tallies a predecessor exported for the names this process has not counted. The
    /// whole state is rejected on any deviation.
    pub(super) fn adopt(&self, state: &[u8], now: u64) -> Result<(), String> {
        let handed = Tables::decode(state, now)?;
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
                .min_by_key(|(_, tally)| (tally.failures, tally.others_until))
                .map(|(name, _)| *name);
            if let Some(weakest) = weakest {
                self.strangers.remove(&weakest);
            }
        }
        self.strangers.entry(*name).or_default()
    }

    fn decode(state: &[u8], now: u64) -> Result<Tables, String> {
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
            let tally = Tally::from_json(entry, now).map_err(fail)?;
            tables.accounts.insert(name, (password, tally));
        }
        let strangers = list("strangers")?;
        if strangers.len() > MAX_STRANGERS {
            return Err(format!("More than {MAX_STRANGERS} strangers"));
        }
        for (index, entry) in strangers.iter().enumerate() {
            let fail = |error: String| format!("strangers[{index}]: {error}");
            let name = digest(entry, "name").map_err(fail)?;
            let tally = Tally::from_json(entry, now).map_err(fail)?;
            tables.strangers.insert(name, tally);
        }
        Ok(tables)
    }
}

/// `"key":"<64 lowercase hex digits>",`
fn push_digest(out: &mut String, key: &str, digest: &[u8; 32]) {
    let _ = write!(out, "\"{key}\":\"");
    push_hex(out, digest);
    out.push_str("\",");
}

fn digest(value: &Json, key: &str) -> Result<[u8; 32], String> {
    value
        .get(key)
        .and_then(Json::as_str)
        .and_then(from_lower_hex_array)
        .ok_or_else(|| format!("{key} must be 64 lowercase hex digits"))
}

fn number(value: &Json, key: &str) -> Result<u64, String> {
    value
        .get(key)
        .and_then(Json::as_u64)
        .ok_or_else(|| format!("{key} must be a non-negative integer"))
}

/// The time a wait left at export ends, on this process's clock.
fn wait_until(value: &Json, now: u64) -> Result<u64, String> {
    let left = number(value, "wait_ms")?;
    if left > LAST_WAIT_MS {
        return Err("wait_ms is longer than the longest wait".to_string());
    }
    Ok(now + left)
}

impl Tally {
    fn claim(&mut self, network: &[u8; 32], now: u64) -> Turn {
        if self.failures >= MAX_FAILURES {
            return Turn::Locked;
        }
        let until = match self.known.iter_mut().find(|(known, _)| known == network) {
            Some((_, until)) => until,
            None => &mut self.others_until,
        };
        if *until > now {
            return Turn::Wait((*until - now).div_ceil(1000));
        }
        self.failures += 1;
        *until = now + wait_after(self.failures);
        Turn::Go
    }

    fn succeeded(&mut self, network: &[u8; 32]) {
        self.failures = 0;
        self.others_until = 0;
        self.known.retain(|(known, _)| known != network);
        for (_, until) in &mut self.known {
            *until = 0;
        }
        // As many as the account may hold sessions, so the places it is signed in from stay known.
        if self.known.len() >= MAX_USER_SESSIONS {
            self.known.remove(0);
        }
        self.known.push((*network, 0));
    }

    /// The tally's keys, then the end of the object they are in.
    fn push_json(&self, out: &mut String, now: u64) {
        let left = |until: u64| until.saturating_sub(now);
        let _ = write!(
            out,
            "\"failures\":{},\"wait_ms\":{},\"networks\":[",
            self.failures,
            left(self.others_until)
        );
        for (index, (network, until)) in self.known.iter().enumerate() {
            out.push_str(if index == 0 { "{" } else { ",{" });
            push_digest(out, "network", network);
            let _ = write!(out, "\"wait_ms\":{}}}", left(*until));
        }
        out.push_str("]}");
    }

    fn from_json(value: &Json, now: u64) -> Result<Tally, String> {
        let failures = u8::try_from(number(value, "failures")?)
            .ok()
            .filter(|failures| *failures <= MAX_FAILURES)
            .ok_or_else(|| format!("failures past the limit of {MAX_FAILURES}"))?;
        let networks = value
            .get("networks")
            .and_then(Json::as_array)
            .ok_or("networks must be an array")?;
        if networks.len() > MAX_USER_SESSIONS {
            return Err(format!("More than {MAX_USER_SESSIONS} networks"));
        }
        let known = networks
            .iter()
            .map(|network| Ok((digest(network, "network")?, wait_until(network, now)?)))
            .collect::<Result<_, String>>()?;
        Ok(Tally {
            failures,
            others_until: wait_until(value, now)?,
            known,
        })
    }
}

/// 30 seconds after the first wrong password, growing evenly to an hour before the last.
fn wait_after(failures: u8) -> u64 {
    let step = u64::from(failures.clamp(1, MAX_FAILURES - 1) - 1);
    let steps = u64::from(MAX_FAILURES - 2);
    FIRST_WAIT_MS + (LAST_WAIT_MS - FIRST_WAIT_MS) * step / steps
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: [u8; 32] = [0xa1; 32];
    const PASSWORD: [u8; 32] = [0xb2; 32];
    const HOME: [u8; 32] = [0xc3; 32];
    const ELSEWHERE: [u8; 32] = [0xd4; 32];

    /// Sends `count` wrong passwords from `network`, each as soon as it is taken, and returns the
    /// time after the last.
    fn fail(guesses: &PasswordGuesses, network: &[u8; 32], count: u8, mut now: u64) -> u64 {
        for _ in 0..count {
            loop {
                match guesses.claim(&ALICE, Some(&PASSWORD), network, now) {
                    Turn::Go => break,
                    Turn::Wait(secs) => now += secs * 1000,
                    Turn::Locked => panic!("한도 전에 잠겼습니다"),
                }
            }
        }
        now
    }

    fn sign_in(guesses: &PasswordGuesses, network: &[u8; 32], now: u64) {
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), network, now),
            Turn::Go
        );
        guesses.succeeded(&ALICE, &PASSWORD, network);
    }

    #[test]
    fn a_hundred_wrong_passwords_in_a_row_lock_the_password_until_it_is_replaced() {
        let guesses = PasswordGuesses::default();
        sign_in(&guesses, &HOME, 0);
        let now = fail(&guesses, &ELSEWHERE, MAX_FAILURES, 0) + LAST_WAIT_MS;
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, now),
            Turn::Locked
        );
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &HOME, now),
            Turn::Locked,
            "로그인한 적 있는 네트워크도 잠긴 비밀번호로는 들어오지 못해야 합니다"
        );
        assert_eq!(
            guesses.claim(&ALICE, Some(&[0xe5; 32]), &ELSEWHERE, now),
            Turn::Go,
            "새 비밀번호는 실패를 처음부터 세야 합니다"
        );
    }

    #[test]
    fn the_wait_grows_from_30_seconds_to_an_hour() {
        assert_eq!(wait_after(1), FIRST_WAIT_MS);
        assert_eq!(wait_after(MAX_FAILURES - 1), LAST_WAIT_MS);
        assert!(
            (1..MAX_FAILURES - 1).all(|n| wait_after(n) < wait_after(n + 1)),
            "실패가 쌓일수록 대기가 길어져야 합니다"
        );
        let guesses = PasswordGuesses::default();
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, 0),
            Turn::Go
        );
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, 0),
            Turn::Wait(FIRST_WAIT_MS / 1000),
            "동시에 보낸 시도는 대기 하나를 나눠 쓰지 못해야 합니다"
        );
    }

    #[test]
    fn networks_that_signed_in_skip_the_wait_but_not_the_limit() {
        let guesses = PasswordGuesses::default();
        sign_in(&guesses, &HOME, 0);
        let now = fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1, 0);
        assert!(matches!(
            guesses.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, now),
            Turn::Wait(_)
        ));
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &HOME, now),
            Turn::Go,
            "로그인한 적 있는 네트워크가 다른 곳의 실패 때문에 기다렸습니다"
        );
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &HOME, now + LAST_WAIT_MS),
            Turn::Locked,
            "로그인한 적 있는 네트워크의 실패도 같은 한도로 세야 합니다"
        );
    }

    #[test]
    fn a_correct_password_forgets_the_wrong_ones() {
        let guesses = PasswordGuesses::default();
        sign_in(&guesses, &HOME, 0);
        let now = fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1, 0);
        sign_in(&guesses, &HOME, now);
        let now = fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1, now);
        assert!(matches!(
            guesses.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, now),
            Turn::Wait(_)
        ));
        sign_in(&guesses, &HOME, now);
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, now),
            Turn::Go,
            "맞는 비밀번호 뒤에도 이전 대기가 남았습니다"
        );
    }

    #[test]
    fn a_name_that_is_not_an_account_answers_like_one() {
        let account = PasswordGuesses::default();
        let stranger = PasswordGuesses::default();
        let mut now = 0;
        loop {
            let expected = account.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, now);
            assert_eq!(
                stranger.claim(&ALICE, None, &ELSEWHERE, now),
                expected,
                "계정이 없는 이름도 계정과 같은 답을 받아야 합니다"
            );
            match expected {
                Turn::Go => {}
                Turn::Wait(secs) => now += secs * 1000,
                Turn::Locked => break,
            }
        }
    }

    #[test]
    fn invented_names_stay_bounded_and_the_most_tried_one_stays() {
        let guesses = PasswordGuesses::default();
        let target = [0xff; 32];
        assert_eq!(guesses.claim(&target, None, &ELSEWHERE, 0), Turn::Go);
        assert_eq!(
            guesses.claim(&target, None, &ELSEWHERE, FIRST_WAIT_MS),
            Turn::Go
        );
        for i in 0..2 * MAX_STRANGERS as u64 {
            let mut name = [0; 32];
            name[..8].copy_from_slice(&i.to_le_bytes());
            assert_eq!(guesses.claim(&name, None, &ELSEWHERE, 0), Turn::Go);
        }
        let tables = guesses.0.lock_recover();
        assert_eq!(tables.strangers.len(), MAX_STRANGERS);
        assert_eq!(
            tables.strangers[&target].failures, 2,
            "실패가 많은 이름이 지어낸 이름에 밀려났습니다"
        );
    }

    #[test]
    fn handed_over_guesses_keep_the_lock_the_count_and_the_wait_left() {
        const BOB: [u8; 32] = [0xb0; 32];
        const STRANGER: [u8; 32] = [0xee; 32];
        let before = PasswordGuesses::default();
        sign_in(&before, &HOME, 0);
        let now = fail(&before, &ELSEWHERE, MAX_FAILURES - 1, 0);
        let waiting = before.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, now);
        assert!(matches!(waiting, Turn::Wait(_)));
        before.0.lock_recover().account(&BOB, &PASSWORD).failures = MAX_FAILURES;
        assert_eq!(before.claim(&STRANGER, None, &ELSEWHERE, now), Turn::Go);

        let after = PasswordGuesses::default();
        let later = 7_000_000_000;
        after.adopt(&before.export(now), later).unwrap();
        assert_eq!(
            after.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, later),
            waiting,
            "넘겨받은 대기는 남은 시간만큼 이어져야 합니다"
        );
        assert_eq!(
            after.claim(&ALICE, Some(&PASSWORD), &HOME, later),
            Turn::Go,
            "로그인한 적 있는 네트워크도 넘겨받아야 합니다"
        );
        assert_eq!(
            after.claim(&ALICE, Some(&PASSWORD), &HOME, later + LAST_WAIT_MS),
            Turn::Locked,
            "넘겨받은 실패 횟수에 이어서 세야 합니다"
        );
        assert_eq!(
            after.claim(&BOB, Some(&PASSWORD), &HOME, later),
            Turn::Locked,
            "잠긴 비밀번호는 프로세스가 바뀌어도 잠겨 있어야 합니다"
        );
        assert_eq!(
            after.claim(&STRANGER, None, &ELSEWHERE, later),
            Turn::Wait(FIRST_WAIT_MS / 1000),
            "계정이 없는 이름의 기록도 넘겨받아야 합니다"
        );
    }

    #[test]
    fn a_handed_over_state_that_deviates_is_rejected_whole() {
        let account = |failures: u8, wait_ms: u64| {
            let mut out = String::from("{");
            push_digest(&mut out, "name", &ALICE);
            push_digest(&mut out, "password", &PASSWORD);
            let _ = write!(
                out,
                "\"failures\":{failures},\"wait_ms\":{wait_ms},\"networks\":[]}}"
            );
            out
        };
        let state = |accounts: &[String]| {
            format!("{{\"accounts\":[{}],\"strangers\":[]}}", accounts.join(","))
        };
        let guesses = PasswordGuesses::default();
        for (deviation, state) in [
            (
                "실패 횟수가 한도를 넘음",
                state(&[account(MAX_FAILURES + 1, 0)]),
            ),
            (
                "대기가 가장 긴 대기보다 김",
                state(&[account(1, LAST_WAIT_MS + 1)]),
            ),
            (
                "두 번째 항목만 어긋남",
                state(&[account(1, 0), account(1, 0).replace("a1", "A1")]),
            ),
            (
                "계정이 없는 이름이 너무 많음",
                format!(
                    "{{\"accounts\":[],\"strangers\":[{}]}}",
                    vec![account(1, 0).replace(",\"password\"", ",\"p\""); MAX_STRANGERS + 1]
                        .join(",")
                ),
            ),
        ] {
            assert!(guesses.adopt(state.as_bytes(), 0).is_err(), "{deviation}");
        }
        assert!(
            guesses.0.lock_recover().accounts.is_empty(),
            "거절한 상태의 일부를 들였습니다"
        );
        let extended = account(1, 0).replace("\"networks\"", "\"later\":true,\"networks\"");
        guesses.adopt(state(&[extended]).as_bytes(), 0).unwrap();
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
            sign_in(&guesses, &[n; 32], 0);
        }
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &ELSEWHERE, 0),
            Turn::Go
        );
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &[0; 32], 0),
            Turn::Wait(FIRST_WAIT_MS / 1000),
            "가장 오래 전에 로그인한 네트워크를 잊어야 합니다"
        );
        assert_eq!(
            guesses.claim(&ALICE, Some(&PASSWORD), &[MAX_USER_SESSIONS as u8; 32], 0),
            Turn::Go,
            "최근에 로그인한 네트워크는 기억해야 합니다"
        );
    }
}
