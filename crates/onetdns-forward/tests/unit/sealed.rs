use super::*;
use std::sync::atomic::Ordering;

use onetdns_core::MutexExt;

use crate::testing::sealing::{landed, KeyServer, ANSWER};
use crate::testing::tls::server_config;
use crate::testing::{answer_for, query};

const LIMIT: Duration = Duration::from_secs(10);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

type TestKeeper = Keeper<Arc<KeyServer>>;

fn keeper() -> (Arc<KeyServer>, Arc<TestKeeper>) {
    let server = KeyServer::renewed_in(DAY);
    (server.clone(), Keeper::new(server))
}

fn trust() -> Arc<TrustStore> {
    Arc::new(TrustStore::empty())
}

fn sealed(keeper: &Arc<TestKeeper>, trust: &TrustStore) -> Option<Box<dyn Sealed>> {
    let wire = query("sealed.test").try_encode().unwrap();
    keeper.clone().seal(&wire, true, trust).unwrap()
}

#[test]
fn whoever_asks_during_a_fetch_waits_for_the_same_one() {
    let (server, keeper) = keeper();
    let trust = trust();
    let going = server.fetching.lock_recover();
    let waits = [(); 3].map(|()| keeper.clone().fetch(&trust, LIMIT));
    assert!(waits.iter().all(|wait| wait.landed().is_none()));
    assert!(sealed(&keeper, &trust).is_none());
    drop(going);
    assert!(waits.iter().all(|wait| landed(wait) == Ok(())));
    assert_eq!(server.fetched(), 1);
    assert_eq!(sealed(&keeper, &trust).unwrap().packet()[0], 1);
}

#[test]
fn a_fetch_asked_for_after_another_landed_takes_its_key() {
    let (server, keeper) = keeper();
    let trust = trust();
    for _ in 0..2 {
        assert_eq!(landed(&keeper.clone().fetch(&trust, LIMIT)), Ok(()));
    }
    assert_eq!(server.fetched(), 1);
}

#[test]
fn a_server_is_asked_for_its_key_until_the_timeout() {
    let (server, keeper) = keeper();
    let asked = Instant::now();
    landed(&keeper.fetch(&trust(), LIMIT)).unwrap();
    let deadline = *server.deadline.get().unwrap();
    assert!((asked + LIMIT..=Instant::now() + LIMIT).contains(&deadline));
}

#[test]
fn a_key_fetched_under_one_trust_store_is_not_used_under_another() {
    let (server, keeper) = keeper();
    let (one, another) = (trust(), server_config(b"h2").1);
    landed(&keeper.clone().fetch(&one, LIMIT)).unwrap();
    assert!(sealed(&keeper, &another).is_none());
    landed(&keeper.clone().fetch(&another, LIMIT)).unwrap();
    assert!(sealed(&keeper, &another).is_some());
    assert_eq!(server.fetched(), 2);
}

#[test]
fn a_failed_fetch_leaves_the_key_it_was_to_replace() {
    let server = KeyServer::renewed_in(Duration::ZERO);
    let keeper = Keeper::new(server.clone());
    let trust = trust();
    landed(&keeper.clone().fetch(&trust, LIMIT)).unwrap();
    server.refuses.store(true, Ordering::SeqCst);
    let failed = landed(&keeper.clone().fetch(&trust, LIMIT));
    assert_eq!(failed, Err(ForwardError::Io("no key today".into())));
    let sealed = sealed(&keeper, &trust).unwrap();
    assert_eq!(sealed.packet()[0], 1);
    let left = sealed.renew_at().saturating_duration_since(Uptime::now());
    assert!(!left.is_zero(), "실패한 갱신을 바로 되풀이합니다");
}

#[test]
fn an_answer_is_taken_only_for_the_query_it_was_sealed_with() {
    let (_, keeper) = keeper();
    let trust = trust();
    landed(&keeper.clone().fetch(&trust, LIMIT)).unwrap();
    let sealed = sealed(&keeper, &trust).unwrap();
    let mut asked = Message::parse(&sealed.packet()[1..]).unwrap();
    let question = asked.questions[0].clone();
    let open = |key: u8, asked: &Message| {
        let answer = answer_for(asked, ANSWER).try_encode().unwrap();
        sealed.open(&question, &[&[key], &answer[..]].concat())
    };
    assert_eq!(open(1, &asked).unwrap().answers.len(), 1);
    assert!(open(2, &asked).is_err(), "다른 키로 봉한 답을 받았습니다");
    asked.header.id ^= 1;
    assert!(open(1, &asked).is_err(), "다른 질의의 답을 받았습니다");
}

#[test]
fn a_query_that_needs_its_packet_no_more_holds_none() {
    let (_, keeper) = keeper();
    let trust = trust();
    landed(&keeper.clone().fetch(&trust, LIMIT)).unwrap();
    let mut sealed = sealed(&keeper, &trust).unwrap();
    sealed.drop_packet();
    assert!(sealed.packet().is_empty());
}

#[test]
fn only_a_status_that_shows_another_key_moves_the_renewal_up() {
    let (_, keeper) = keeper();
    let trust = trust();
    landed(&keeper.clone().fetch(&trust, LIMIT)).unwrap();
    let sealed = sealed(&keeper, &trust).unwrap();
    let left = || sealed.renew_at().saturating_duration_since(Uptime::now());
    let refused = sealed.refused(500).to_string();
    assert!(
        refused.contains("500") && !refused.contains("key"),
        "{refused}"
    );
    assert!(left() > DAY / 2);
    let refused = sealed.refused(401).to_string();
    assert!(
        refused.contains("401; its key may have changed"),
        "{refused}"
    );
    assert!(left() < DAY / 2);
}

#[test]
fn a_fetch_ends_in_the_time_it_was_given() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let keeper = Keeper::new(crate::odoh::Target {
        addr: silent.local_addr().unwrap(),
        name: "silent.test".into(),
    });
    let wait = keeper.fetch(&trust(), Duration::from_millis(100));
    let error = landed(&wait).unwrap_err().to_string();
    assert!(error.contains("timed out"), "{error}");
}
