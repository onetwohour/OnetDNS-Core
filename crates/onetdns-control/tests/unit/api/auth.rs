use super::*;
use std::net::SocketAddr;

use crate::api::audit::bearer_actor;
use crate::api::caller::{Caller, Route};
use crate::api::controls::FilterApply;
use crate::api::testing::{hash_eventually, login_eventually};

impl Auth {
    /// Wrong passwords in a row against the account's current password.
    pub(crate) fn wrong_passwords(&self, name: &str) -> u8 {
        let users = self.users.lock_recover();
        let user = users
            .iter()
            .find(|user| user.name == name)
            .expect("no such user");
        self.guesses
            .failures(&name_digest(name), &password_digest(user))
    }

    pub(crate) fn idle_expiry_ms(&self, token: &str) -> Option<u64> {
        self.sessions
            .0
            .lock_recover()
            .get(&credential_digest("session", &[token]))
            .map(|s| s.idle_expires_ms)
    }
}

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
fn an_account_with_all_its_sessions_loses_only_its_own_oldest() {
    let auth = Auth::default();
    let open = |name: &str| auth.issue_session(Role::Admin, name.into(), name.into());
    let bob = open("bob");
    let alice = [open("alice"), open("alice"), open("alice")];
    let mut sessions = auth.sessions.0.lock_recover();
    let digest = |token: &String| credential_digest("session", &[token]);
    for (order, token) in alice.iter().enumerate() {
        let session = sessions.get_mut(&digest(token)).unwrap();
        session.absolute_expires_ms += order as u64;
    }
    let newest = sessions[&digest(&alice[2])].clone();
    admit(&mut sessions, [4; 32], newest.clone(), 4);
    assert_eq!(sessions.len(), 5);
    admit(&mut sessions, [5; 32], newest, 3);
    assert_eq!(sessions.len(), 4);
    drop(sessions);
    let open = |token: &String| auth.role_for_session(token).is_some();
    assert_eq!(alice.each_ref().map(open), [false, false, true]);
    assert!(open(&bob));
}

#[test]
fn what_accounts_have_the_server_keep_fits_what_requests_may_hold() {
    let kept = |accounts: usize| accounts * kept_per_account(accounts, 100) * 100;
    let limit = Holder::ControlRequests.bytes();
    for accounts in [1, 7] {
        assert!((limit - 100 * accounts..=limit).contains(&kept(accounts)));
    }
    assert_eq!(kept_per_account(0, 100), kept_per_account(1, 100));
    assert_eq!(kept_per_account(usize::MAX, 100), 1);
}

#[test]
fn an_expired_session_names_nobody() {
    let auth = Auth::default();
    let token = auth.issue_session(Role::Admin, "alice".into(), "alice".into());
    assert_eq!(auth.session_name(&token).as_deref(), Some("alice"));
    let digest = credential_digest("session", &[&token]);
    auth.sessions
        .0
        .lock_recover()
        .get_mut(&digest)
        .unwrap()
        .idle_expires_ms = 0;
    assert_eq!(auth.role_for_session(&token), None);
    assert_eq!(auth.session_name(&token), None);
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
    let session = running.issue_session(alice.role, alice.name.clone(), user_credential_id(&alice));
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
/// The expiries go as the time left, which each side counts on its own uptime.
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
    let adopted = decode_sessions(&encode_sessions(&sessions, 1_000), 3_000).unwrap();
    assert_eq!(adopted.len(), 1, "끝난 세션까지 넘겼습니다");
    assert_eq!(
        (
            adopted[0].1.idle_expires_ms,
            adopted[0].1.absolute_expires_ms
        ),
        (63_000, 93_000),
        "넘겨받은 세션의 남은 시간이 달라졌습니다"
    );
}

#[test]
fn exported_sessions_off_the_format_are_rejected_whole() {
    let key = "ab".repeat(32);
    let good = format!(
        r#"{{"sessions":[{{"key":"{key}","role":"admin","name":"alice","credential":"user-1","idle_ms":1,"absolute_ms":2}}]}}"#
    );
    let decode = |state: &str| decode_sessions(state.as_bytes(), 0);
    assert_eq!(decode(&good).unwrap().len(), 1);
    for later in [
        good.replace(r#""sessions":"#, r#""later":0,"sessions":"#),
        good.replace(r#""key":"#, r#""later":0,"key":"#),
    ] {
        assert_eq!(
            decode(&later).map(|adopted| adopted.len()),
            Ok(1),
            "모르는 키 때문에 세션을 버렸습니다: {later}"
        );
    }
    let later_role = good.replace(r#""sessions":["#, r#""sessions":[{"role":"root"},"#);
    assert_eq!(
        decode(&later_role).map(|adopted| adopted.len()),
        Ok(1),
        "모르는 역할의 세션만 빼야 합니다"
    );
    for broken in [
        good.replace(&key, &"AB".repeat(32)),
        good.replace(&key, &"ab".repeat(31)),
        good.replace(r#""admin""#, "1"),
        good.replace(r#""idle_ms":1"#, r#""idle_ms":"1""#),
        good.replace(r#","absolute_ms":2"#, ""),
        good.replace(r#""alice""#, "7"),
        good.replace(
            r#""idle_ms":1"#,
            &format!(r#""idle_ms":{}"#, SESSION_IDLE_TTL_MS + 1),
        ),
        good.replace(
            r#""absolute_ms":2"#,
            &format!(r#""absolute_ms":{}"#, SESSION_ABSOLUTE_TTL_MS + 1),
        ),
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
        if_match: None,
        create_only: false,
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
