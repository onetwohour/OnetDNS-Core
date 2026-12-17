//! Accounts, roles, sessions, password checks, and credential digests.

use std::sync::{Arc, Mutex, OnceLock};

use hmac::{Hmac, Mac};
use onetdns_core::{from_lower_hex_array, json, push_hex, Clocks, MutexExt, SecretString};
use sha2::Sha256;

use super::guesses::{PasswordGuesses, Turn};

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
pub(super) const MAX_USER_SESSIONS: usize = 8;

#[derive(Debug, PartialEq, Eq)]
/// Why a password was not accepted. A busy KDF stays apart from a wrong password; merging them
/// would tell a valid user their password is wrong because of someone else's load.
pub(super) enum Refusal {
    Wrong,
    /// Seconds until this network may try again.
    Wait(u64),
    /// Too many wrong passwords in a row; only a new password signs in.
    Locked,
    /// No KDF slot free, or this network already has a check running.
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
    guesses: PasswordGuesses,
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
        self.reconcile_guesses();
    }

    /// Keeps sign-ins across a config apply.
    pub fn with_sessions(mut self, sessions: SessionStore) -> Self {
        self.sessions = sessions;
        self.reconcile_sessions();
        self
    }

    /// Keeps the count of wrong passwords across a config apply.
    pub fn with_password_guesses(mut self, guesses: PasswordGuesses) -> Self {
        self.guesses = guesses;
        self.reconcile_guesses();
        self
    }

    fn reconcile_guesses(&self) {
        let names: Vec<[u8; 32]> = self
            .users
            .lock_recover()
            .iter()
            .map(|user| name_digest(&user.name))
            .collect();
        self.guesses.retain_accounts(&names);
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

    /// The wrong passwords counted, for a successor process. Keyed by digests as the sessions are.
    pub fn export_password_guesses(&self) -> Vec<u8> {
        self.guesses.export(now_ms())
    }

    /// Takes the wrong passwords a predecessor counted, then drops the accounts this process's
    /// config does not have.
    pub fn adopt_password_guesses(&self, state: &[u8]) -> Result<(), String> {
        self.guesses.adopt(state, now_ms())?;
        self.reconcile_guesses();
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

    /// Checks a password for `name` from `network` within the guess limit. Runs the KDF for a name
    /// that is not an account too, so timing does not reveal which names exist.
    pub(super) fn check_password(
        &self,
        network: &str,
        name: &str,
        password: &str,
    ) -> Result<UserCred, Refusal> {
        let network = credential_digest("network", &[network]);
        let slot = crate::password::KdfSlot::acquire(Some(network)).ok_or(Refusal::Busy)?;
        let user = self
            .users
            .lock_recover()
            .iter()
            .find(|user| user.name == name)
            .cloned();
        let name = name_digest(name);
        let stored = user.as_ref().map(password_digest);
        match self
            .guesses
            .claim(&name, stored.as_ref(), &network, now_ms())
        {
            Turn::Go => {}
            Turn::Wait(secs) => return Err(Refusal::Wait(secs)),
            Turn::Locked => return Err(Refusal::Locked),
        }
        let hash = user.as_ref().map(|user| user.hash.as_str());
        if !crate::password::verify_password(&slot, password, hash) {
            return Err(Refusal::Wrong);
        }
        let (Some(user), Some(stored)) = (user, stored) else {
            return Err(Refusal::Wrong);
        };
        self.guesses.succeeded(&name, &stored, &network);
        Ok(user)
    }

    /// Session token, role and user name.
    pub(super) fn login(
        &self,
        network: &str,
        name: &str,
        password: &str,
    ) -> Result<(String, Role, String), Refusal> {
        let user = self.check_password(network, name, password)?;
        let credential_id = user_credential_id(&user);
        let token = self.issue_session(user.role, user.name.clone(), credential_id);
        Ok((token, user.role, user.name))
    }

    /// Wrong passwords in a row against the account's current password.
    #[cfg(test)]
    pub(super) fn wrong_passwords(&self, name: &str) -> u8 {
        let users = self.users.lock_recover();
        let user = users
            .iter()
            .find(|user| user.name == name)
            .expect("no such user");
        self.guesses
            .failures(&name_digest(name), &password_digest(user))
    }

    #[cfg(test)]
    pub(super) fn idle_expiry_ms(&self, token: &str) -> Option<u64> {
        self.sessions
            .0
            .lock_recover()
            .get(&credential_digest("session", &[token]))
            .map(|s| s.idle_expires_ms)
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

/// The name comes from the request body and can be as long as it, so tables keep its digest.
fn name_digest(name: &str) -> [u8; 32] {
    credential_digest("login-name", &[name])
}

/// Changes with the password, so a new one starts the count of wrong passwords over.
fn password_digest(user: &UserCred) -> [u8; 32] {
    credential_digest("password", &[user.hash.as_str()])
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

    use crate::api::audit::bearer_actor;
    use crate::api::caller::{Caller, Route};
    use crate::api::controls::FilterApply;
    use crate::api::testing::{hash_eventually, login_eventually};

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
    /// A host usually holds a whole /64, so counting by address would let one act as many networks.
    fn proxied_ipv6_clients_are_one_network_per_64() {
        let proxy: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let caller = |client: &str| Caller {
            peer: Some(proxy),
            route: Route::Proxied {
                client: Some(client.parse().unwrap()),
            },
            filter_apply: FilterApply::Wait,
        };
        assert_eq!(
            caller("2001:db8:1:2::1").login_source(),
            caller("2001:db8:1:2:ffff::1").login_source(),
            "/64 안의 주소는 한 네트워크로 세야 합니다"
        );
        assert_ne!(
            caller("2001:db8:1:2::1").login_source(),
            caller("2001:db8:1:3::1").login_source(),
            "다른 /64 는 다른 네트워크로 세야 합니다"
        );
    }

    fn alice() -> Vec<UserCred> {
        vec![UserCred {
            name: "alice".into(),
            hash: hash_eventually("correct horse battery").into(),
            role: Role::Admin,
        }]
    }

    #[test]
    fn wrong_passwords_stay_counted_across_a_config_apply() {
        let users = alice();
        let guesses = PasswordGuesses::default();
        let first = Auth::default()
            .with_users(users.clone())
            .with_password_guesses(guesses.clone());
        assert_eq!(
            login_eventually(&first, "alice", "a wrong password").err(),
            Some(Refusal::Wrong)
        );
        let next = Auth::default()
            .with_users(users)
            .with_password_guesses(guesses);
        assert_eq!(
            next.wrong_passwords("alice"),
            1,
            "설정을 적용하자 틀린 비밀번호 기록이 사라졌습니다"
        );
    }

    #[test]
    /// A new password is how a locked account signs in again.
    fn a_new_password_starts_the_count_over() {
        let auth = Auth::default().with_users(alice());
        assert_eq!(
            login_eventually(&auth, "alice", "a wrong password").err(),
            Some(Refusal::Wrong)
        );
        assert_eq!(auth.wrong_passwords("alice"), 1);
        assert!(auth.update_user_hash("alice", hash_eventually("a brand new passphrase")));
        assert_eq!(
            auth.wrong_passwords("alice"),
            0,
            "새 비밀번호가 이전 비밀번호의 실패를 물려받았습니다"
        );
    }

    #[test]
    /// On Linux any address in 127.0.0.0/8 connects, so counting by address would let one program
    /// act as many networks.
    fn direct_loopback_callers_are_one_network() {
        let first = Caller::direct(Some("127.0.0.2:40000".parse().unwrap()));
        let second = Caller::direct(Some("127.0.0.3:40001".parse().unwrap()));
        assert_eq!(first.login_source(), second.login_source());
    }
}
