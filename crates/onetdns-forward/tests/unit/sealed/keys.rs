use super::*;
use onetdns_tls::TrustStore;

use crate::trust::tls_cache_scope;

const HOUR: Duration = Duration::from_secs(60 * 60);

fn scope() -> TlsCacheScope {
    tls_cache_scope(&TrustStore::empty())
}

fn left(at: Uptime) -> Duration {
    at.saturating_duration_since(Uptime::now())
}

fn keys(scope: TlsCacheScope, renew_in: Duration) -> Keys<u8> {
    let keys = Keys::default();
    keys.settle(scope, Ok(Fetched::expiring(1, Duration::MAX, renew_in)))
        .unwrap();
    keys
}

#[test]
fn a_daily_key_is_renewed_in_the_second_half_of_the_day() {
    let picks: std::collections::BTreeSet<_> =
        (0..1_000).map(|_| Fetched::daily(()).renew_in).collect();
    assert!(picks.len() > 1);
    assert!(picks
        .iter()
        .all(|pick| (KEPT_FOR / 2..=KEPT_FOR).contains(pick)));
}

#[test]
fn a_key_is_used_until_it_expires_or_no_renewal_was_tried_for_a_day() {
    let now = Uptime::now();
    let held = |expires_at| Held {
        key: Arc::new(()),
        scope: scope(),
        expires_at,
        tried_at: now,
        renew_at: now,
    };
    assert!(held(now + HOUR).usable_until() == now + HOUR);
    assert!(held(now + 2 * KEPT_FOR).usable_until() == now + KEPT_FOR);

    let scope = scope();
    let keys = Keys::default();
    let expired = Fetched::expiring(1, Duration::ZERO, HOUR);
    keys.settle(scope, Ok(expired)).unwrap();
    assert!(keys.current(scope).is_none());
}

#[test]
fn a_failed_fetch_leaves_nothing_where_nothing_was() {
    let (scope, keys) = (scope(), Keys::<u8>::default());
    let failed = keys.settle(scope, Err(ForwardError::Timeout));
    assert_eq!(failed, Err(ForwardError::Timeout));
    assert!(keys.current(scope).is_none());
}

#[test]
fn a_failed_renewal_is_tried_again_soon_but_not_at_once() {
    let scope = scope();
    let keys = keys(scope, Duration::ZERO);
    assert!(!keys.is_fresh(scope));
    let tried = |keys: &Keys<u8>| Option::as_ref(&keys.0.load()).unwrap().tried_at;
    let before = tried(&keys);
    std::thread::sleep(Duration::from_millis(20));
    assert!(keys.settle(scope, Err(ForwardError::Timeout)).is_err());
    assert!(tried(&keys) > before);
    assert!(keys.is_fresh(scope));
    let current = keys.current(scope).unwrap();
    assert_eq!(*current.key(), 1);
    assert!(left(keys.renew_at(&current)) <= RENEWED_WITHIN);
}

#[test]
fn a_renewal_moved_up_keeps_its_first_time() {
    let scope = scope();
    let keys = keys(scope, HOUR);
    let current = keys.current(scope).unwrap();
    assert!(left(keys.renew_at(&current)) > RENEWED_WITHIN);
    let picked = keys.renew_soon(&current);
    assert!(left(picked) <= RENEWED_WITHIN);
    for _ in 0..100 {
        assert!(keys.renew_soon(&current) == picked);
        assert!(keys.renew_at(&current) == picked);
    }
    assert!(left(current.held().renew_at) > RENEWED_WITHIN);
}

#[test]
fn a_renewal_is_owed_at_a_time_of_its_own_once_its_time_has_passed() {
    let scope = scope();
    let owed: std::collections::HashSet<_> = (0..20)
        .map(|_| {
            let keys = keys(scope, Duration::ZERO);
            let current = keys.current(scope).unwrap();
            left(keys.renew_at(&current)).as_secs()
        })
        .collect();
    assert!(owed.len() > 1, "질의한 바로 뒤에 키를 가져갑니다");
}

#[test]
fn a_query_sealed_with_the_last_key_moves_no_renewal_of_the_next() {
    let scope = scope();
    let keys = keys(scope, HOUR);
    let last = keys.current(scope).unwrap();
    keys.settle(scope, Ok(Fetched::expiring(2, Duration::MAX, HOUR)))
        .unwrap();
    assert!(left(keys.renew_soon(&last)) > RENEWED_WITHIN);
}
