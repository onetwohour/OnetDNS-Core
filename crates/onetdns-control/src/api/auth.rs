//! Accounts, roles, sessions, sign-in pacing, and credential digests.

use std::sync::{Arc, Mutex, OnceLock};

use hmac::{Hmac, Mac};
use onetdns_core::{from_lower_hex_array, json, push_hex, Clocks, MutexExt, SecretString};
use sha2::Sha256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Admin,
    ReadOnly,
}

impl Role {
    /// Name used in the audit log and in exported sessions.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::ReadOnly => "readonly",
        }
    }

    fn from_name(name: &str) -> Option<Role> {
        match name {
            "admin" => Some(Role::Admin),
            "readonly" => Some(Role::ReadOnly),
            _ => None,
        }
    }

    /// Read-only callers may send GET, diagnostic POSTs that change nothing, and their own password
    /// change. Blocking diagnostics would make operators reach for an admin token to investigate,
    /// which is worse. HEAD is not routed, so it is not allowed here either.
    pub(super) fn allows(self, method: &str, path: &str) -> bool {
        self == Role::Admin
            || method == "GET"
            || (method == "POST"
                && matches!(
                    path,
                    "/v1/password" | "/v1/explain" | "/v1/resolve" | "/v1/policies/simulate"
                ))
    }
}

#[derive(Clone)]
/// A dashboard user. Only the password hash is kept.
pub struct UserCred {
    pub name: String,
    pub hash: SecretString,
    pub role: Role,
}

#[derive(Clone)]
struct Session {
    role: Role,
    name: String,
    /// Credential used to sign in; a password change ends the sessions made with the old one.
    credential_id: String,
    idle_expires_ms: u64,
    absolute_expires_ms: u64,
}

#[derive(Clone, Default)]
/// Survives config generations, so applying config does not sign anyone out.
pub struct SessionStore(Arc<Mutex<std::collections::HashMap<[u8; 32], Session>>>);

/// Copy of the store for rolling back a failed config apply.
pub struct SessionCheckpoint(std::collections::HashMap<[u8; 32], Session>);

impl SessionStore {
    pub fn checkpoint(&self) -> SessionCheckpoint {
        SessionCheckpoint(self.0.lock_recover().clone())
    }

    pub fn restore(&self, checkpoint: SessionCheckpoint) {
        *self.0.lock_recover() = checkpoint.0;
    }
}

/// Bumped with the handoff protocol version when the format changes.
const SESSIONS_VERSION: u64 = 1;

/// `{"version":1,"sessions":[[key, role, name, credential, idle_expires_ms, absolute_expires_ms]]}`
/// for the sessions still valid, with the expiries on the wall clock as earlier versions write them.
fn encode_sessions(
    sessions: &std::collections::HashMap<[u8; 32], Session>,
    clocks: Clocks,
) -> Vec<u8> {
    let entries: Vec<String> = sessions
        .iter()
        .filter(|(_, session)| {
            session.idle_expires_ms > clocks.uptime && session.absolute_expires_ms > clocks.uptime
        })
        .map(|(digest, session)| {
            let mut key = String::with_capacity(64);
            push_hex(&mut key, digest);
            format!(
                "[\"{key}\",\"{}\",{},{},\"{}\",\"{}\"]",
                session.role.as_str(),
                json::escape(&session.name),
                json::escape(&session.credential_id),
                clocks.wall_of(session.idle_expires_ms),
                clocks.wall_of(session.absolute_expires_ms)
            )
        })
        .collect();
    format!(
        "{{\"version\":{SESSIONS_VERSION},\"sessions\":[{}]}}",
        entries.join(",")
    )
    .into_bytes()
}

/// Reads `encode_sessions`, moving the expiries onto uptime; rejects the whole state on any
/// deviation.
fn decode_sessions(state: &[u8], clocks: Clocks) -> Result<Vec<([u8; 32], Session)>, String> {
    let text = std::str::from_utf8(state).map_err(|_| "The sessions are not valid text")?;
    let top = json::parse(text)?;
    let json::Json::Obj(fields) = &top else {
        return Err("The sessions must be an object".to_string());
    };
    if fields.len() != 2
        || fields
            .iter()
            .any(|(key, _)| !matches!(key.as_str(), "version" | "sessions"))
    {
        return Err("The sessions do not match the current format".to_string());
    }
    if top.get("version").and_then(json::Json::as_u64) != Some(SESSIONS_VERSION) {
        return Err(format!(
            "The sessions format version must be {SESSIONS_VERSION}"
        ));
    }
    let entries = top
        .get("sessions")
        .and_then(json::Json::as_array)
        .ok_or("The sessions must be an array")?;
    if entries.len() > MAX_SESSIONS {
        return Err(format!("More than {MAX_SESSIONS} sessions"));
    }
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let fail = |what: &str| format!("sessions[{index}]: {what}");
            let values = entry
                .as_array()
                .filter(|values| values.len() == 6)
                .ok_or_else(|| fail("must be an array of six entries"))?;
            let text = |at: usize, what: &str| values[at].as_str().ok_or_else(|| fail(what));
            let digest = from_lower_hex_array(text(0, "the key must be a string")?)
                .ok_or_else(|| fail("the key must be 64 lowercase hex digits"))?;
            let role = Role::from_name(text(1, "the role must be a string")?)
                .ok_or_else(|| fail("unknown role"))?;
            let expiry = |at: usize| {
                crate::persist::exact_u64(&values[at])
                    .map(|wall| clocks.uptime_of(wall))
                    .map_err(|reason| fail(&reason))
            };
            Ok((
                digest,
                Session {
                    role,
                    name: text(2, "the name must be a string")?.to_string(),
                    credential_id: text(3, "the credential must be a string")?.to_string(),
                    idle_expires_ms: expiry(4)?,
                    absolute_expires_ms: expiry(5)?,
                },
            ))
        })
        .collect()
}

/// Milliseconds since boot, which sessions and sign-in limits are timed by: setting the wall clock
/// neither stretches nor ends them.
fn now_ms() -> u64 {
    onetdns_core::uptime().as_millis() as u64
}

/// NIST SP 800-63B-4's AAL2 limits: an hour without activity, a day after sign-in.
const SESSION_IDLE_TTL_MS: u64 = 60 * 60 * 1000;
pub(super) const SESSION_ABSOLUTE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_SESSIONS: usize = 1024;
const MAX_USER_SESSIONS: usize = 8;
/// Window in which sign-in failures are counted.
const LOGIN_WINDOW_MS: u64 = 5 * 60 * 1000;
/// How long sign-in stays blocked once failures reach the limit.
const LOGIN_BLOCK_MS: u64 = 15 * 60 * 1000;
/// Failures allowed per source and user.
const MAX_LOGIN_FAILURES: u32 = 8;

/// Failures allowed per source, across user names.
const MAX_SOURCE_LOGIN_FAILURES: u32 = 40;

/// Sign-in failures through one reverse proxy accepted without pacing. Behind a proxy the source
/// comes from X-Forwarded-For, which other programs on the proxy host can forge, so failures are
/// also limited per proxy. Blocking would let one attacker lock out every admin behind the proxy,
/// so the proxy is only slowed down. Larger than the per-source limit, so one source using up its
/// limit does not slow the others.
const PROXY_LOGIN_FAILURE_BURST: u64 = 2 * MAX_SOURCE_LOGIN_FAILURES as u64;

/// Pace of further failures through a proxy once the burst is used up.
const PROXY_LOGIN_FAILURE_INTERVAL_MS: u64 = 1000;
/// Entries kept per sign-in failure table.
const MAX_LOGIN_ATTEMPT_KEYS: usize = 4096;
/// Failures on one account from networks without a recent sign-in to it before that account is
/// paced. Per-source limits do not stop guesses spread over many networks.
const ACCOUNT_LOGIN_FAILURE_BURST: u32 = 20;
/// Once an account is paced, networks without a recent sign-in to it get one attempt per interval.
const ACCOUNT_LOGIN_INTERVAL_MS: u64 = 30 * 1000;
/// An account's failure count starts over after this long without a failure.
const ACCOUNT_LOGIN_QUIET_MS: u64 = 15 * 60 * 1000;
/// How long a network that signed in to an account bypasses that account's pacing, so a guessing
/// attacker does not slow down admins signing in from where they usually do.
const KNOWN_LOGIN_NETWORK_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Account and network pairs remembered; kept in memory only, so a restart forgets them.
const MAX_KNOWN_LOGIN_NETWORKS: usize = 4096;

struct LoginAttempt {
    window_start_ms: u64,
    failures: u32,
    /// No attempt is accepted before this.
    blocked_until_ms: u64,
}

struct AccountPace {
    failures: u32,
    last_failure_ms: u64,
    /// Once paced, the next attempt from a network without a recent sign-in waits until this.
    next_ms: u64,
}

impl AccountPace {
    fn paced(&self, now: u64) -> bool {
        self.failures >= ACCOUNT_LOGIN_FAILURE_BURST
            && now.saturating_sub(self.last_failure_ms) <= ACCOUNT_LOGIN_QUIET_MS
    }
}

/// Keeps a wrong credential apart from an overloaded KDF; merging them would tell a valid user
/// their password is wrong because of someone else's load.
pub(super) enum LoginResult {
    /// Session token, role and user name.
    Success(String, Role, String),
    Invalid,
    /// Too many password checks in progress.
    Busy,
}

#[derive(Default)]
/// Bearer tokens from config and sessions from sign-in, mapped onto the same roles.
pub struct Auth {
    /// Keyed digests of admin tokens; the tokens themselves are not kept.
    admin: Mutex<Vec<[u8; 32]>>,
    /// Keyed digests of read-only tokens.
    readonly: Mutex<Vec<[u8; 32]>>,
    users: Mutex<Vec<UserCred>>,
    sessions: SessionStore,
    /// Sign-in failures per source, and per source and user. Keyed by digest, since the user name
    /// comes from the request body and could be up to a megabyte long.
    login_attempts: Mutex<std::collections::HashMap<[u8; 32], LoginAttempt>>,

    /// Per reverse proxy: the time, in ms, from which failures are accepted without pacing again.
    proxy_login_pace: Mutex<std::collections::HashMap<String, u64>>,

    /// Per account: failures from networks without a recent sign-in to it.
    account_login_pace: Mutex<std::collections::HashMap<[u8; 32], AccountPace>>,

    /// Per account and network: when that network last signed in to the account.
    known_login_networks: Mutex<std::collections::HashMap<[u8; 32], u64>>,

    /// One-time code required to create the first admin account; cleared once it exists.
    setup_code: Mutex<Option<SetupCode>>,
}

struct SetupCode {
    /// Keyed digest; the code itself is not kept.
    digest: [u8; 32],
    /// File the code was written to, shown on the setup screen.
    file: String,
}

impl Auth {
    pub fn single_admin(token: SecretString) -> Self {
        let admin = if token.is_empty() {
            vec![]
        } else {
            vec![credential_digest("token", &[token.as_str()])]
        };
        Auth {
            admin: Mutex::new(admin),
            ..Default::default()
        }
    }

    pub fn new(admin: Vec<SecretString>, readonly: Vec<SecretString>) -> Self {
        let f = |v: Vec<SecretString>| {
            v.into_iter()
                .filter(|token| !token.is_empty())
                .map(|token| credential_digest("token", &[token.as_str()]))
                .collect()
        };
        Auth {
            admin: Mutex::new(f(admin)),
            readonly: Mutex::new(f(readonly)),
            ..Default::default()
        }
    }

    pub fn with_users(mut self, users: Vec<UserCred>) -> Self {
        self.users = Mutex::new(users);
        self
    }

    /// Sessions opened with a removed token end at once; otherwise they would keep the access.
    pub fn replace_tokens(&self, admin: Vec<SecretString>, readonly: Vec<SecretString>) {
        let digest = |tokens: Vec<SecretString>| {
            tokens
                .into_iter()
                .filter(|token| !token.is_empty())
                .map(|token| credential_digest("token", &[token.as_str()]))
                .collect()
        };
        *self.admin.lock_recover() = digest(admin);
        *self.readonly.lock_recover() = digest(readonly);
        self.reconcile_sessions();
    }

    /// Syncs accounts with the config file. Accounts do not affect DNS, so changing them needs no
    /// DNS restart, and a file edited outside the server takes effect here without one. Sessions of
    /// removed accounts are dropped by `reconcile_sessions`.
    pub fn replace_users(&self, users: Vec<UserCred>) {
        *self.users.lock_recover() = users;
        self.reconcile_sessions();
    }

    /// Keeps sign-ins across a config apply.
    pub fn with_sessions(mut self, sessions: SessionStore) -> Self {
        self.sessions = sessions;
        self.reconcile_sessions();
        self
    }

    /// Drops sessions of users whose credential was removed or changed, which would otherwise keep
    /// access.
    fn reconcile_sessions(&self) {
        let now = now_ms();
        let users = self.users.lock_recover().clone();
        let mut valid = std::collections::HashMap::<String, Role>::new();
        for digest in self.admin.lock_recover().iter() {
            valid.insert(
                credential_fingerprint_from_digest("token", digest),
                Role::Admin,
            );
        }
        for digest in self.readonly.lock_recover().iter() {
            valid.insert(
                credential_fingerprint_from_digest("token", digest),
                Role::ReadOnly,
            );
        }
        for user in &users {
            valid.insert(user_credential_id(user), user.role);
        }
        self.sessions.0.lock_recover().retain(|_, session| {
            session.idle_expires_ms > now
                && session.absolute_expires_ms > now
                && valid.get(&session.credential_id) == Some(&session.role)
        });
    }

    /// The sessions still valid, for a successor process. They are keyed by digests under this
    /// process's credential key, so only a process sharing that key can use them.
    pub fn export_sessions(&self) -> Vec<u8> {
        encode_sessions(&self.sessions.0.lock_recover(), Clocks::now_ms())
    }

    /// Adds the sessions a predecessor exported, then drops those this process's tokens and
    /// accounts no longer allow.
    pub fn adopt_sessions(&self, state: &[u8]) -> Result<(), String> {
        let adopted = decode_sessions(state, Clocks::now_ms())?;
        {
            let mut sessions = self.sessions.0.lock_recover();
            for (digest, session) in adopted {
                sessions.entry(digest).or_insert(session);
            }
        }
        self.reconcile_sessions();
        Ok(())
    }

    pub fn has_users(&self) -> bool {
        !self.users.lock_recover().is_empty()
    }

    /// Reaching the dashboard does not mean being allowed to edit the config file: anyone can
    /// reach a public origin, and on a shared machine other users' programs reach loopback too. So
    /// the first account needs a code that only someone who can read the file next to the config
    /// knows.
    pub fn set_setup_code(&self, code: &str, file: String) {
        *self.setup_code.lock_recover() = Some(SetupCode {
            digest: credential_digest("setup", &[code]),
            file,
        });
    }

    /// Called once the account exists or there is nowhere to put the code.
    pub fn clear_setup_code(&self) {
        *self.setup_code.lock_recover() = None;
    }

    /// Constant-time; always false without a code.
    pub(super) fn setup_code_matches(&self, offered: &str) -> bool {
        let digest = credential_digest("setup", &[offered]);
        self.setup_code
            .lock_recover()
            .as_ref()
            .is_some_and(|code| ct_eq(&digest, &code.digest))
    }

    pub(super) fn setup_code_file(&self) -> Option<String> {
        self.setup_code
            .lock_recover()
            .as_ref()
            .map(|code| code.file.clone())
    }

    /// Constant-time comparison.
    pub(super) fn role_for(&self, token: &str) -> Option<Role> {
        if token.is_empty() {
            return None;
        }
        let digest = credential_digest("token", &[token]);
        if self
            .admin
            .lock_recover()
            .iter()
            .any(|value| ct_eq(&digest, value))
        {
            return Some(Role::Admin);
        }
        if self
            .readonly
            .lock_recover()
            .iter()
            .any(|value| ct_eq(&digest, value))
        {
            return Some(Role::ReadOnly);
        }
        None
    }

    /// A bearer token, when sent, decides alone; a wrong one is not rescued by a valid session.
    /// Falling back to the session would skip the CSRF check, which treats the request as bearer,
    /// while the authority came from the cookie.
    pub(super) fn resolve(&self, bearer: &str, session: &str) -> Option<Role> {
        if bearer.is_empty() {
            self.role_for_session(session)
        } else {
            self.role_for(bearer)
        }
    }

    /// `None` once expired. Checking is not activity; `note_activity` is.
    pub(super) fn role_for_session(&self, token: &str) -> Option<Role> {
        if token.is_empty() {
            return None;
        }
        let now = now_ms();
        let mut map = self.sessions.0.lock_recover();
        map.retain(|_, s| s.idle_expires_ms > now && s.absolute_expires_ms > now);
        map.get(&credential_digest("session", &[token]))
            .map(|s| s.role)
    }

    /// Restarts a live session's idle time, never past its absolute expiry.
    pub(super) fn note_activity(&self, token: &str) {
        if token.is_empty() {
            return;
        }
        let now = now_ms();
        let mut map = self.sessions.0.lock_recover();
        let Some(s) = map.get_mut(&credential_digest("session", &[token])) else {
            return;
        };
        if s.idle_expires_ms > now && s.absolute_expires_ms > now {
            s.idle_expires_ms = now
                .saturating_add(SESSION_IDLE_TTL_MS)
                .min(s.absolute_expires_ms);
        }
    }

    /// Sessions are capped per user and in total; the oldest go first.
    fn issue_session(&self, role: Role, name: String, credential_id: String) -> String {
        let token = crate::password::new_session_token();
        let token_digest = credential_digest("session", &[&token]);
        let now = now_ms();
        let mut sessions = self.sessions.0.lock_recover();
        sessions.retain(|_, session| {
            session.idle_expires_ms > now && session.absolute_expires_ms > now
        });
        let mut own: Vec<([u8; 32], u64)> = sessions
            .iter()
            .filter(|(_, session)| session.name == name)
            .map(|(key, session)| (*key, session.absolute_expires_ms))
            .collect();
        own.sort_by_key(|(_, expires)| *expires);
        while own.len() >= MAX_USER_SESSIONS {
            if let Some((key, _)) = own.first().copied() {
                sessions.remove(&key);
                own.remove(0);
            } else {
                break;
            }
        }
        while sessions.len() >= MAX_SESSIONS {
            let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, session)| session.absolute_expires_ms)
                .map(|(key, _)| *key)
            else {
                break;
            };
            sessions.remove(&oldest);
        }
        sessions.insert(
            token_digest,
            Session {
                role,
                name,
                credential_id,
                idle_expires_ms: now.saturating_add(SESSION_IDLE_TTL_MS),
                absolute_expires_ms: now.saturating_add(SESSION_ABSOLUTE_TTL_MS),
            },
        );
        token
    }

    /// Runs one hash verification even for an unknown user, so timing does not reveal which names
    /// exist.
    pub(super) fn login(&self, name: &str, password: &str) -> LoginResult {
        let user = {
            let users = self.users.lock_recover();
            users.iter().find(|u| u.name == name).cloned()
        };
        let verified = match &user {
            Some(u) => crate::password::verify_password_result(password, &u.hash),
            None => crate::password::verify_password_result(
                password,
                "pbkdf2-sha256$600000$00000000000000000000000000000000$\
                     0000000000000000000000000000000000000000000000000000000000000000",
            ),
        };
        match verified {
            crate::password::VerifyResult::Busy => return LoginResult::Busy,
            crate::password::VerifyResult::Mismatch => return LoginResult::Invalid,
            crate::password::VerifyResult::Match => {}
        }
        let Some(user) = user else {
            return LoginResult::Invalid;
        };
        let credential_id = user_credential_id(&user);
        let token = self.issue_session(user.role, user.name.clone(), credential_id);
        LoginResult::Success(token, user.role, user.name)
    }

    fn login_source_bucket(source: &str) -> [u8; 32] {
        credential_digest("login-source", &[source])
    }

    fn login_user_bucket(source: &str, user: &str) -> [u8; 32] {
        credential_digest("login-user", &[source, user])
    }

    fn login_account_bucket(user: &str) -> [u8; 32] {
        credential_digest("login-account", &[user])
    }

    fn known_login_network_key(source: &str, user: &str) -> [u8; 32] {
        credential_digest("login-known", &[source, user])
    }

    fn login_network_known(&self, source: &str, user: &str, now: u64) -> bool {
        self.known_login_networks
            .lock_recover()
            .get(&Self::known_login_network_key(source, user))
            .is_some_and(|signed_in| now.saturating_sub(*signed_in) <= KNOWN_LOGIN_NETWORK_MS)
    }

    /// Seconds until this source and user may try again, or `None` if they may now. `proxy` is the
    /// reverse proxy the request came through. An attempt allowed on a paced account takes that
    /// account's next slot, so concurrent attempts cannot share one.
    pub(super) fn login_retry_after(
        &self,
        source: &str,
        proxy: Option<&str>,
        user: &str,
    ) -> Option<u64> {
        let now = now_ms();
        let mut attempts = self.login_attempts.lock_recover();
        attempts.retain(|_, attempt| {
            attempt.blocked_until_ms > now
                || now.saturating_sub(attempt.window_start_ms) <= LOGIN_WINDOW_MS
        });
        let blocked_until = [
            Self::login_source_bucket(source),
            Self::login_user_bucket(source, user),
        ]
        .iter()
        .filter_map(|key| attempts.get(key))
        .map(|attempt| attempt.blocked_until_ms)
        .max()
        .unwrap_or(0);
        drop(attempts);
        let paced_until = proxy.map_or(0, |proxy| {
            let next = self
                .proxy_login_pace
                .lock_recover()
                .get(proxy)
                .copied()
                .unwrap_or(0);
            next.saturating_sub((PROXY_LOGIN_FAILURE_BURST - 1) * PROXY_LOGIN_FAILURE_INTERVAL_MS)
        });
        let mut until = blocked_until.max(paced_until);
        if until <= now && !self.login_network_known(source, user, now) {
            until = Self::take_account_login_slot(
                &mut self.account_login_pace.lock_recover(),
                &Self::login_account_bucket(user),
                now,
            );
        }
        (until > now).then(|| (until - now).div_ceil(1000))
    }

    /// The time an attempt on a paced account must wait for; when it may go now, it moves the next
    /// slot one interval on and returns 0.
    fn take_account_login_slot(
        pace: &mut std::collections::HashMap<[u8; 32], AccountPace>,
        account: &[u8; 32],
        now: u64,
    ) -> u64 {
        let Some(entry) = pace.get_mut(account).filter(|entry| entry.paced(now)) else {
            return 0;
        };
        if entry.next_ms > now {
            return entry.next_ms;
        }
        entry.next_ms = now + ACCOUNT_LOGIN_INTERVAL_MS;
        0
    }

    /// Stale entries are dropped. When the table is full, the entry with the fewest failures goes,
    /// so names invented to fill it cannot evict an account under attack.
    fn record_account_login_failure(
        pace: &mut std::collections::HashMap<[u8; 32], AccountPace>,
        account: [u8; 32],
        now: u64,
    ) {
        pace.retain(|_, entry| now.saturating_sub(entry.last_failure_ms) <= ACCOUNT_LOGIN_QUIET_MS);
        if !pace.contains_key(&account) && pace.len() >= MAX_LOGIN_ATTEMPT_KEYS {
            if let Some(weakest) = pace
                .iter()
                .min_by_key(|(_, entry)| (entry.failures, entry.last_failure_ms))
                .map(|(key, _)| *key)
            {
                pace.remove(&weakest);
            }
        }
        let entry = pace.entry(account).or_insert(AccountPace {
            failures: 0,
            last_failure_ms: now,
            next_ms: 0,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure_ms = now;
        if entry.failures >= ACCOUNT_LOGIN_FAILURE_BURST {
            entry.next_ms = entry.next_ms.max(now + ACCOUNT_LOGIN_INTERVAL_MS);
        }
    }

    /// Only a successful sign-in adds an entry, so the table cannot be filled without a password.
    fn remember_login_network(&self, source: &str, user: &str, now: u64) {
        let mut known = self.known_login_networks.lock_recover();
        known.retain(|_, signed_in| now.saturating_sub(*signed_in) <= KNOWN_LOGIN_NETWORK_MS);
        let key = Self::known_login_network_key(source, user);
        if !known.contains_key(&key) && known.len() >= MAX_KNOWN_LOGIN_NETWORKS {
            if let Some(oldest) = known
                .iter()
                .min_by_key(|(_, signed_in)| **signed_in)
                .map(|(key, _)| *key)
            {
                known.remove(&oldest);
            }
        }
        known.insert(key, now);
    }

    #[cfg(test)]
    pub(super) fn idle_expiry_ms(&self, token: &str) -> Option<u64> {
        self.sessions
            .0
            .lock_recover()
            .get(&credential_digest("session", &[token]))
            .map(|s| s.idle_expires_ms)
    }

    #[cfg(test)]
    fn login_allowed(&self, source: &str, proxy: Option<&str>, user: &str) -> bool {
        self.login_retry_after(source, proxy, user).is_none()
    }

    /// Success clears only that user's failures. Source and proxy records stay; clearing them would
    /// let each sign-in to one's own account refill the guesses against other accounts.
    pub(super) fn record_login_result(
        &self,
        source: &str,
        proxy: Option<&str>,
        user: &str,
        success: bool,
    ) {
        let now = now_ms();
        if success {
            self.login_attempts
                .lock_recover()
                .remove(&Self::login_user_bucket(source, user));
            self.remember_login_network(source, user, now);
            return;
        }
        if !self.login_network_known(source, user, now) {
            Self::record_account_login_failure(
                &mut self.account_login_pace.lock_recover(),
                Self::login_account_bucket(user),
                now,
            );
        }
        let mut attempts = self.login_attempts.lock_recover();
        for (key, limit) in [
            (Self::login_user_bucket(source, user), MAX_LOGIN_FAILURES),
            (Self::login_source_bucket(source), MAX_SOURCE_LOGIN_FAILURES),
        ] {
            Self::record_login_failure(&mut attempts, key, limit, now);
        }
        drop(attempts);
        if let Some(proxy) = proxy {
            Self::pace_proxy_failure(&mut self.proxy_login_pace.lock_recover(), proxy, now);
        }
    }

    /// Pushes the proxy's next allowed time back one interval. Expired entries act like missing
    /// ones and are dropped. A wide trusted proxy range such as 127.0.0.0/8 lets a local program
    /// create entries endlessly, so the table is capped and the entry that frees up first is
    /// evicted.
    fn pace_proxy_failure(
        pace: &mut std::collections::HashMap<String, u64>,
        proxy: &str,
        now: u64,
    ) {
        pace.retain(|_, next| *next > now);
        if !pace.contains_key(proxy) && pace.len() >= MAX_LOGIN_ATTEMPT_KEYS {
            if let Some(soonest) = pace
                .iter()
                .min_by_key(|(_, next)| **next)
                .map(|(key, _)| key.clone())
            {
                pace.remove(&soonest);
            }
        }
        let next = pace.entry(proxy.to_string()).or_insert(0);
        *next = (*next).max(now) + PROXY_LOGIN_FAILURE_INTERVAL_MS;
    }

    /// Evicts the oldest entry when the table is full.
    fn record_login_failure(
        attempts: &mut std::collections::HashMap<[u8; 32], LoginAttempt>,
        key: [u8; 32],
        limit: u32,
        now: u64,
    ) {
        if !attempts.contains_key(&key) && attempts.len() >= MAX_LOGIN_ATTEMPT_KEYS {
            if let Some(oldest) = attempts
                .iter()
                .min_by_key(|(_, attempt)| attempt.window_start_ms)
                .map(|(key, _)| *key)
            {
                attempts.remove(&oldest);
            }
        }
        let attempt = attempts.entry(key).or_insert(LoginAttempt {
            window_start_ms: now,
            failures: 0,
            blocked_until_ms: 0,
        });
        if now.saturating_sub(attempt.window_start_ms) > LOGIN_WINDOW_MS {
            attempt.window_start_ms = now;
            attempt.failures = 0;
            attempt.blocked_until_ms = 0;
        }
        attempt.failures = attempt.failures.saturating_add(1);
        if attempt.failures >= limit {
            attempt.blocked_until_ms = now.saturating_add(LOGIN_BLOCK_MS);
        }
    }

    /// For the audit log.
    pub(super) fn session_name(&self, token: &str) -> Option<String> {
        let digest = credential_digest("session", &[token]);
        self.sessions
            .0
            .lock_recover()
            .get(&digest)
            .map(|s| s.name.clone())
    }

    /// Distinguishes a busy KDF from a mismatch.
    pub(super) fn verify_user(&self, name: &str, password: &str) -> crate::password::VerifyResult {
        let hash = {
            let users = self.users.lock_recover();
            users
                .iter()
                .find(|user| user.name == name)
                .map(|user| user.hash.clone())
        };
        hash.as_deref()
            .map(|stored| crate::password::verify_password_result(password, stored))
            .unwrap_or(crate::password::VerifyResult::Mismatch)
    }

    /// Opens a session for an account just created, without verifying the password again: this
    /// server stored it in the same request, and a busy KDF would fail a valid account. `None` if
    /// the account disappeared meanwhile.
    pub(super) fn start_session_for(&self, name: &str) -> Option<(String, Role)> {
        let user = {
            let users = self.users.lock_recover();
            users.iter().find(|user| user.name == name).cloned()
        }?;
        let credential_id = user_credential_id(&user);
        let token = self.issue_session(user.role, user.name.clone(), credential_id);
        Some((token, user.role))
    }

    /// Adds the first admin only when there is no account. Checking and adding under one lock keeps
    /// two concurrent requests from creating two admins. Returns whether it added one.
    pub(super) fn add_first_user(&self, name: String, hash: String) -> bool {
        let mut users = self.users.lock_recover();
        if !users.is_empty() {
            return false;
        }
        users.push(UserCred {
            name,
            hash: hash.into(),
            role: Role::Admin,
        });
        true
    }

    pub(super) fn update_user_hash(&self, name: &str, hash: String) -> bool {
        let mut users = self.users.lock_recover();
        let Some(user) = users.iter_mut().find(|u| u.name == name) else {
            return false;
        };
        user.hash = hash.into();
        true
    }

    /// Called on password change.
    pub(super) fn revoke_user_sessions(&self, name: &str) {
        self.sessions
            .0
            .lock_recover()
            .retain(|_, session| session.name != name);
    }

    pub(super) fn logout(&self, token: &str) {
        if !token.is_empty() {
            let digest = credential_digest("session", &[token]);
            self.sessions.0.lock_recover().remove(&digest);
        }
    }
}

/// Made on first use unless a predecessor's key was adopted before it.
static CREDENTIAL_KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// The key that credential and session digests are made with. Sessions are kept by digest, so only
/// a process using the same key recognizes them. Never store it.
pub fn credential_key() -> [u8; 32] {
    *CREDENTIAL_KEY.get_or_init(onetdns_core::random_array::<32>)
}

/// Uses the key of the process this one takes over from. Call it before any digest is made, that is
/// before building `Auth`; fails if this process already uses another key.
pub fn adopt_credential_key(key: &[u8; 32]) -> Result<(), String> {
    if CREDENTIAL_KEY.get_or_init(|| *key) == key {
        Ok(())
    } else {
        Err("This process already uses another credential key".to_string())
    }
}

/// Keyed digest of a credential, for the audit log; a leaked log must not grant access.
fn credential_digest(prefix: &str, parts: &[&str]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut hasher =
        HmacSha256::new_from_slice(&credential_key()).expect("HMAC-SHA-256 key length is valid");
    hasher.update(prefix.as_bytes());
    for part in parts {
        hasher.update(&[0]);
        hasher.update(part.as_bytes());
    }
    hasher.finalize().into_bytes().into()
}

/// Short form of the digest for the audit log.
fn credential_fingerprint_from_digest(prefix: &str, digest: &[u8; 32]) -> String {
    let mut id = String::with_capacity(prefix.len() + 21);
    id.push_str(prefix);
    id.push('-');
    push_hex(&mut id, &digest[..10]);
    id
}

pub(super) fn credential_fingerprint(prefix: &str, parts: &[&str]) -> String {
    credential_fingerprint_from_digest(prefix, &credential_digest(prefix, parts))
}

/// Changes when the password changes.
fn user_credential_id(user: &UserCred) -> String {
    credential_fingerprint(
        "user",
        &[&user.name, user.role.as_str(), user.hash.as_str()],
    )
}

/// Constant time; an early return would let token bytes be guessed one at a time from timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;

    use crate::api::audit::bearer_actor;
    use crate::api::caller::{Caller, Route};
    use crate::api::controls::FilterApply;

    #[test]
    fn auth_and_session_stores_keep_only_keyed_digests() {
        let bearer = "admin-token-that-must-not-be-stored";
        let auth = Auth::single_admin(bearer.into());
        let expected_bearer = credential_digest("token", &[bearer]);
        assert_eq!(auth.admin.lock_recover().as_slice(), &[expected_bearer]);
        assert_eq!(auth.role_for(bearer), Some(Role::Admin));

        let store = auth.sessions.clone();
        let session = auth.issue_session(Role::Admin, "admin".into(), bearer_actor(bearer));
        let expected_session = credential_digest("session", &[&session]);
        assert!(store.0.lock_recover().contains_key(&expected_session));
        assert!(store.checkpoint().0.contains_key(&expected_session));
    }

    #[test]
    fn sessions_are_timed_from_boot() {
        let auth = Auth::single_admin("tok".into());
        let before = onetdns_core::uptime().as_millis() as u64;
        let token = auth.issue_session(Role::Admin, "admin".into(), bearer_actor("tok"));
        let after = onetdns_core::uptime().as_millis() as u64;
        let expires = auth.sessions.0.lock_recover()[&credential_digest("session", &[&token])]
            .absolute_expires_ms;
        assert!(
            (before + SESSION_ABSOLUTE_TTL_MS..=after + SESSION_ABSOLUTE_TTL_MS).contains(&expires),
            "세션 만료를 부팅 이후 시간으로 재지 않습니다"
        );
    }

    #[test]
    fn login_throttle_isolates_users_but_caps_rotation_per_source() {
        let auth = Auth::default();
        let source = "127.0.0.1";
        for _ in 0..MAX_LOGIN_FAILURES {
            auth.record_login_result(source, None, "alice", false);
        }
        assert!(
            !auth.login_allowed(source, None, "alice"),
            "실패가 누적된 사용자만 차단"
        );
        assert!(
            auth.login_allowed(source, None, "bob"),
            "다른 사용자의 로그인은 막지 않음"
        );

        for i in 0..MAX_SOURCE_LOGIN_FAILURES {
            auth.record_login_result(source, None, &format!("ghost{i}"), false);
        }
        assert!(
            !auth.login_allowed(source, None, "bob"),
            "사용자명 회전은 소스 집계로 차단"
        );
        assert!(
            auth.login_allowed("192.0.2.9", None, "bob"),
            "다른 소스는 영향 없음"
        );
    }

    #[test]
    fn shared_session_store_survives_auth_rebuild() {
        let store = SessionStore::default();
        let auth1 = Auth::single_admin("tok".into()).with_sessions(store.clone());
        let actor = bearer_actor("tok");
        let session = auth1.issue_session(Role::Admin, actor.clone(), actor);

        let auth2 = Auth::single_admin("tok".into()).with_sessions(store);
        assert_eq!(auth2.role_for_session(&session), Some(Role::Admin));

        auth2.logout(&session);
        assert_eq!(auth1.role_for_session(&session), None);
    }

    #[test]
    fn session_checkpoint_restores_sessions_after_failed_auth_rebuild() {
        let store = SessionStore::default();
        let auth1 = Auth::single_admin("old-token".into()).with_sessions(store.clone());
        let actor = bearer_actor("old-token");
        let session = auth1.issue_session(Role::Admin, actor.clone(), actor);
        let checkpoint = store.checkpoint();

        let auth2 = Auth::single_admin("new-token".into()).with_sessions(store.clone());
        assert_eq!(auth2.role_for_session(&session), None);
        store.restore(checkpoint);
        assert_eq!(auth1.role_for_session(&session), Some(Role::Admin));
    }

    #[test]
    /// The successor accepts the predecessor's session tokens, except those its own accounts no
    /// longer allow.
    fn exported_sessions_sign_in_on_the_successor_while_their_credential_stands() {
        let alice = UserCred {
            name: "alice".into(),
            hash: "password-hash".into(),
            role: Role::Admin,
        };
        let running = Auth::new(vec![], vec![]).with_users(vec![alice.clone()]);
        let session =
            running.issue_session(alice.role, alice.name.clone(), user_credential_id(&alice));
        let exported = running.export_sessions();

        let successor = Auth::new(vec![], vec![]).with_users(vec![alice.clone()]);
        successor.adopt_sessions(&exported).unwrap();
        assert_eq!(successor.role_for_session(&session), Some(Role::Admin));
        let expires = |auth: &Auth| {
            auth.sessions.0.lock_recover()[&credential_digest("session", &[&session])]
                .absolute_expires_ms
        };
        // Each side reads its two clocks one after the other; a minute covers any delay between.
        assert!(
            expires(&successor).abs_diff(expires(&running)) < 60_000,
            "넘겨받은 세션의 만료 시각이 넘긴 쪽과 다릅니다"
        );

        let changed = UserCred {
            hash: "new-password-hash".into(),
            ..alice
        };
        let successor = Auth::new(vec![], vec![]).with_users(vec![changed]);
        successor.adopt_sessions(&exported).unwrap();
        assert_eq!(successor.role_for_session(&session), None);
    }

    #[test]
    fn the_credential_key_in_use_cannot_be_replaced() {
        let key = credential_key();
        assert_eq!(adopt_credential_key(&key), Ok(()));
        let mut other = key;
        other[0] ^= 1;
        assert!(adopt_credential_key(&other).is_err());
        assert_eq!(credential_key(), key);
    }

    #[test]
    /// Earlier versions write and read the expiries on the wall clock; each side moves them from and
    /// onto its own uptime.
    fn handed_over_sessions_keep_their_time_left() {
        let session = |idle_expires_ms, absolute_expires_ms| Session {
            role: Role::Admin,
            name: "alice".into(),
            credential_id: "user-1".into(),
            idle_expires_ms,
            absolute_expires_ms,
        };
        let sessions = std::collections::HashMap::from([
            ([1; 32], session(61_000, 91_000)),
            ([2; 32], session(1_000, 91_000)),
        ]);
        let sent = encode_sessions(
            &sessions,
            Clocks {
                wall: 1_800_000_000_000,
                uptime: 1_000,
            },
        );
        let text = String::from_utf8(sent.clone()).unwrap();
        assert!(
            text.contains(r#""1800000060000","1800000090000""#),
            "넘기는 만료 시각이 벽시계 시각이 아닙니다: {text}"
        );
        let adopted = decode_sessions(
            &sent,
            Clocks {
                wall: 1_800_000_002_000,
                uptime: 3_000,
            },
        )
        .unwrap();
        assert_eq!(adopted.len(), 1, "끝난 세션까지 넘겼습니다");
        assert_eq!(
            (
                adopted[0].1.idle_expires_ms,
                adopted[0].1.absolute_expires_ms
            ),
            (61_000, 91_000),
            "넘겨받은 세션의 남은 시간이 달라졌습니다"
        );
    }

    #[test]
    fn exported_sessions_off_the_format_are_rejected_whole() {
        let key = "ab".repeat(32);
        let good =
            format!(r#"{{"version":1,"sessions":[["{key}","admin","alice","user-1","1","2"]]}}"#);
        let decode = |state: &str| decode_sessions(state.as_bytes(), Clocks::now_ms());
        assert_eq!(decode(&good).unwrap().len(), 1);
        for broken in [
            good.replace(r#""version":1"#, r#""version":2"#),
            good.replace(r#""sessions":"#, r#""extra":0,"sessions":"#),
            good.replace(&key, &"AB".repeat(32)),
            good.replace(&key, &"ab".repeat(31)),
            good.replace(r#""admin""#, r#""root""#),
            good.replace(r#""1","2""#, r#"1,"2""#),
            good.replace(r#""1","2""#, r#""1","2","3""#),
            good.replace(r#""alice""#, "7"),
        ] {
            assert!(decode(&broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn shared_session_store_drops_removed_bearer_credentials() {
        let store = SessionStore::default();
        let auth1 = Auth::single_admin("old-token".into()).with_sessions(store.clone());
        let actor = bearer_actor("old-token");
        let session = auth1.issue_session(Role::Admin, actor.clone(), actor);

        let auth2 = Auth::single_admin("new-token".into()).with_sessions(store);
        assert_eq!(auth2.role_for_session(&session), None);
    }

    #[test]
    fn shared_session_store_drops_changed_user_credentials() {
        let store = SessionStore::default();
        let old_user = UserCred {
            name: "alice".into(),
            hash: "old-password-hash".into(),
            role: Role::Admin,
        };
        let auth1 = Auth::new(vec![], vec![])
            .with_users(vec![old_user.clone()])
            .with_sessions(store.clone());
        let session = auth1.issue_session(
            old_user.role,
            old_user.name.clone(),
            user_credential_id(&old_user),
        );

        let new_user = UserCred {
            name: "alice".into(),
            hash: "new-password-hash".into(),
            role: Role::ReadOnly,
        };
        let auth2 = Auth::new(vec![], vec![])
            .with_users(vec![new_user])
            .with_sessions(store);
        assert_eq!(auth2.role_for_session(&session), None);
    }

    #[test]
    fn proxy_login_pacing_keeps_a_bounded_table() {
        let mut pace: std::collections::HashMap<String, u64> = (0..MAX_LOGIN_ATTEMPT_KEYS)
            .map(|i| (format!("127.0.{}.{}", i / 256, i % 256), 2_000 + i as u64))
            .collect();
        Auth::pace_proxy_failure(&mut pace, "127.1.0.1", 1_000);
        assert_eq!(pace.len(), MAX_LOGIN_ATTEMPT_KEYS);
        assert!(
            !pace.contains_key("127.0.0.0"),
            "the soonest entry is evicted"
        );
        assert!(pace.contains_key("127.0.0.1"));

        Auth::pace_proxy_failure(&mut pace, "127.1.0.1", 1_000_000);
        assert_eq!(pace.len(), 1, "expired entries are dropped");
        assert_eq!(
            pace["127.1.0.1"],
            1_000_000 + PROXY_LOGIN_FAILURE_INTERVAL_MS
        );
    }

    #[test]
    /// Blocking per proxy lets one attacker lock out every admin; counting only per client lets a
    /// forged X-Forwarded-For try forever.
    fn proxied_sign_in_failures_are_counted_per_client_and_paced_per_proxy() {
        let auth = Auth::default();
        let proxy = Some("127.0.0.1");
        for i in 0..MAX_SOURCE_LOGIN_FAILURES {
            auth.record_login_result("198.51.100.7", proxy, &format!("ghost{i}"), false);
        }
        assert!(!auth.login_allowed("198.51.100.7", proxy, "alice"));
        assert!(
            auth.login_allowed("203.0.113.9", proxy, "alice"),
            "클라이언트 하나가 한도를 다 쓰자 다른 클라이언트까지 늦춰짐"
        );

        for i in u64::from(MAX_SOURCE_LOGIN_FAILURES)..PROXY_LOGIN_FAILURE_BURST {
            auth.record_login_result(&format!("client{i}"), proxy, &format!("guess{i}"), false);
        }
        assert_eq!(
            auth.login_retry_after("203.0.113.9", proxy, "alice"),
            Some(1),
            "출발지를 바꿔 가며 프록시 한도를 넘겼는데 늦추지 않거나, 1초보다 오래 막음"
        );
        assert!(
            auth.login_allowed("local", None, "alice"),
            "프록시를 거치지 않은 로그인까지 늦춰짐"
        );
        std::thread::sleep(Duration::from_millis(1100));
        assert!(
            auth.login_allowed("203.0.113.9", proxy, "alice"),
            "간격이 지나도 프록시를 거친 로그인을 받지 않음"
        );
    }

    #[test]
    fn proxied_ipv6_sign_in_failures_are_counted_per_64() {
        let auth = Auth::default();
        let proxy: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let caller = |client: &str| Caller {
            peer: Some(proxy),
            route: Route::Proxied {
                client: Some(client.parse().unwrap()),
            },
            filter_apply: FilterApply::Wait,
        };
        for i in 0..MAX_SOURCE_LOGIN_FAILURES {
            let source = caller(&format!("2001:db8:1:2::{:x}", i + 1)).login_source();
            auth.record_login_result(&source, Some("127.0.0.1"), &format!("ghost{i}"), false);
        }
        assert!(
            !auth.login_allowed(
                &caller("2001:db8:1:2:ffff::1").login_source(),
                Some("127.0.0.1"),
                "alice"
            ),
            "/64 안에서 주소를 바꿔 출발지 한도를 피함"
        );
        assert!(
            auth.login_allowed(
                &caller("2001:db8:1:3::1").login_source(),
                Some("127.0.0.1"),
                "alice"
            ),
            "다른 /64 의 클라이언트까지 막힘"
        );
    }

    #[test]
    fn guesses_spread_over_networks_pace_the_account_but_not_known_networks() {
        let auth = Auth::default();
        auth.record_login_result("192.0.2.1", None, "admin", true);
        auth.record_login_result("192.0.2.2", None, "ops", true);
        for i in 0..ACCOUNT_LOGIN_FAILURE_BURST {
            auth.record_login_result(&format!("198.51.100.{i}"), None, "admin", false);
        }
        assert!(
            !auth.login_allowed("203.0.113.9", None, "admin"),
            "guesses from many networks did not pace the account"
        );
        assert!(
            auth.login_allowed("192.0.2.1", None, "admin"),
            "a network that signed in to the account was paced"
        );
        assert!(
            !auth.login_allowed("192.0.2.2", None, "admin"),
            "a sign-in to another account exempted the network"
        );
        assert!(
            auth.login_allowed("203.0.113.9", None, "ops"),
            "pacing one account slowed another"
        );
        // Shortly after boot, uptime does not reach back that far, so the times are given.
        auth.remember_login_network("192.0.2.3", "admin", 0);
        assert!(auth.login_network_known("192.0.2.3", "admin", KNOWN_LOGIN_NETWORK_MS));
        assert!(
            !auth.login_network_known("192.0.2.3", "admin", KNOWN_LOGIN_NETWORK_MS + 1),
            "a sign-in older than the exemption still exempted the network"
        );
    }

    #[test]
    fn a_paced_account_takes_one_attempt_per_interval() {
        let mut pace = std::collections::HashMap::new();
        let account = [7u8; 32];
        let start = 1_000_000;
        for _ in 1..ACCOUNT_LOGIN_FAILURE_BURST {
            Auth::record_account_login_failure(&mut pace, account, start);
        }
        assert_eq!(
            Auth::take_account_login_slot(&mut pace, &account, start),
            0,
            "paced before the burst was used up"
        );
        Auth::record_account_login_failure(&mut pace, account, start);
        let next = start + ACCOUNT_LOGIN_INTERVAL_MS;
        assert_eq!(
            Auth::take_account_login_slot(&mut pace, &account, start),
            next
        );
        assert_eq!(Auth::take_account_login_slot(&mut pace, &account, next), 0);
        assert_eq!(
            Auth::take_account_login_slot(&mut pace, &account, next),
            next + ACCOUNT_LOGIN_INTERVAL_MS,
            "two attempts shared one slot"
        );
        assert_eq!(
            Auth::take_account_login_slot(&mut pace, &account, start + ACCOUNT_LOGIN_QUIET_MS + 1),
            0,
            "pacing outlived the quiet period"
        );
    }

    #[test]
    fn invented_names_cannot_evict_an_account_under_attack() {
        let mut pace = std::collections::HashMap::new();
        let target = [0xff; 32];
        for _ in 0..ACCOUNT_LOGIN_FAILURE_BURST {
            Auth::record_account_login_failure(&mut pace, target, 1_000);
        }
        for i in 0..MAX_LOGIN_ATTEMPT_KEYS as u64 {
            let mut name = [0; 32];
            name[..8].copy_from_slice(&i.to_le_bytes());
            Auth::record_account_login_failure(&mut pace, name, 2_000);
        }
        assert_eq!(pace.len(), MAX_LOGIN_ATTEMPT_KEYS);
        assert!(pace[&target].paced(2_000));
    }

    #[test]
    fn direct_sign_in_failures_share_one_local_bucket() {
        let first = Caller::direct(Some("127.0.0.2:40000".parse().unwrap()));
        let second = Caller::direct(Some("127.0.0.3:40001".parse().unwrap()));
        assert_eq!(first.login_source(), second.login_source());
        assert_eq!(first.login_proxy(), None);
    }
}
