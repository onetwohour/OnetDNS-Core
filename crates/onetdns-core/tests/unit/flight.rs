use super::*;
use std::time::Duration;

type Answer = Result<u16, ()>;
type Table = FlightTable<u16, Answer>;

const KEY: u16 = 7;

fn table() -> Table {
    FlightTable::new(|| Err(()))
}

fn join<V>(table: &FlightTable<u16, V>, key: u16) -> Joined<'_, u16, V> {
    table.join(table.hashed(key), Instant::now())
}

fn lead(table: &Table) -> FlightLeader<'_, u16, Answer> {
    match join(table, KEY) {
        Joined::Leader(leader) => leader,
        Joined::Follower(_) => panic!("첫 요청은 리더여야 합니다"),
    }
}

fn follow(table: &Table) -> Follower<u16, Answer> {
    match join(table, KEY) {
        Joined::Follower(follower) => follower,
        Joined::Leader(_) => panic!("진행 중인 같은 요청은 팔로워여야 합니다"),
    }
}

#[test]
fn a_flight_counts_as_followed_only_while_someone_follows_it() {
    let table = table();
    let _leader = lead(&table);
    assert!(!table.is_followed(|key| *key == KEY));
    let follower = follow(&table);
    assert!(table.is_followed(|key| *key == KEY));
    drop(follower);
    assert!(!table.is_followed(|key| *key == KEY));
}

#[test]
fn a_result_nobody_waits_for_is_not_copied() {
    struct Uncopied;
    impl Clone for Uncopied {
        fn clone(&self) -> Self {
            panic!("기다리는 요청이 없는데 결과를 복사했습니다");
        }
    }
    let table = FlightTable::new(|| Uncopied);
    let Joined::Leader(leader) = join(&table, KEY) else {
        panic!("첫 요청은 리더여야 합니다");
    };
    leader.finish(&Uncopied);
    assert_eq!(table.in_flight(), 0);
}

#[test]
fn a_landing_leaves_a_ticket_for_each_follower_that_asked_for_one() {
    let table = table();
    let mailbox = Arc::new(Mailbox::new().unwrap());
    let leader = lead(&table);
    let (first, second, silent) = (follow(&table), follow(&table), follow(&table));
    assert!(first.notify(&mailbox, 11));
    assert!(second.notify(&mailbox, 12));
    assert_eq!(first.landed(), None);

    leader.finish(&Ok(4));
    let mut tickets = Vec::new();
    mailbox.collect(&mut tickets);
    tickets.sort_unstable();
    assert_eq!(tickets, [11, 12]);
    assert!(
        !silent.notify(&mailbox, 13),
        "이미 끝난 요청에 알림을 걸었습니다"
    );
    for follower in [first, second, silent] {
        assert_eq!(follower.landed(), Some(Ok(4)));
    }
    mailbox.collect(&mut tickets);
    assert_eq!(tickets.len(), 2, "알림이 두 번 왔습니다");
}

#[test]
fn a_flight_handed_to_another_thread_is_followed_by_all_who_ask() {
    let table = Arc::new(table());
    let follow = || table.follow(table.hashed(KEY), Instant::now());
    let (first, leader) = follow();
    let leader = leader.expect("처음 물은 쪽이 리더를 받아야 합니다");
    let (second, none) = follow();
    assert!(none.is_none(), "진행 중인 요청에 리더를 하나 더 냈습니다");
    assert_eq!(first.landed(), None);

    let led = std::thread::spawn(move || leader.finish(&Ok(9)));
    led.join().unwrap();
    assert_eq!(first.landed(), Some(Ok(9)));
    assert_eq!(second.landed(), Some(Ok(9)));
    assert_eq!(table.in_flight(), 0);

    let (follower, leader) = follow();
    drop(leader);
    assert_eq!(
        follower.landed(),
        Some(Err(())),
        "결과 없이 끝난 요청을 기다리는 쪽이 풀려나야 합니다"
    );
}

#[test]
fn followers_waiting_for_one_age_give_up_together() {
    let table = table();
    let begun = Instant::now();
    let join = |after| table.join(table.hashed(KEY), begun + Duration::from_secs(after));
    let _leader = join(0);
    for after in [1, 2] {
        let Joined::Follower(follower) = join(after) else {
            panic!("진행 중인 같은 요청은 팔로워여야 합니다");
        };
        assert_eq!(follower.started(), begun);
    }
}

#[test]
fn a_new_key_leads_however_many_flights_are_in_the_air() {
    let table = table();
    let leaders: Vec<_> = (0..=u16::MAX)
        .map(|key| match join(&table, key) {
            Joined::Leader(leader) => leader,
            Joined::Follower(_) => panic!("새 키의 요청은 리더여야 합니다"),
        })
        .collect();
    assert!(
        matches!(join(&table, 0), Joined::Follower(_)),
        "진행 중인 요청에는 합류시켜야 합니다"
    );
    assert_eq!(table.in_flight(), leaders.len());
}

#[test]
fn a_leader_dropped_without_a_result_fails_its_followers() {
    let table = table();
    let leader = lead(&table);
    let follower = follow(&table);
    drop(leader);
    assert_eq!(follower.landed(), Some(Err(())));
    assert_eq!(table.in_flight(), 0);
}
