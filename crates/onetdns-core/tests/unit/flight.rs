use super::*;

type Answer = Result<u16, ()>;
type Table = FlightTable<u16, Answer>;

const KEY: u16 = 7;

fn table() -> Table {
    FlightTable::new(|| Err(()))
}

fn lead(table: &Table) -> FlightLeader<'_, u16, Answer> {
    match table.join(KEY) {
        Joined::Leader(leader) => leader,
        _ => panic!("첫 요청은 리더여야 합니다"),
    }
}

fn follower(table: &Table) -> Follower<Answer> {
    match table.join(KEY) {
        Joined::Follower(follower) => follower,
        _ => panic!("다른 스레드의 같은 요청은 팔로워여야 합니다"),
    }
}

/// From another thread, since the leader's own thread goes alone.
fn follow(table: &Table) -> Follower<Answer> {
    std::thread::scope(|scope| scope.spawn(|| follower(table)).join().unwrap())
}

#[test]
fn a_waiting_follower_is_woken_with_the_leaders_result() {
    let table = table();
    let leader = lead(&table);
    let (joined, on_join) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let follower = follower(&table);
            joined.send(()).unwrap();
            follower.wait(Duration::from_secs(5))
        });
        on_join.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        leader.finish(&Ok(0x3131));
        assert_eq!(waiting.join().unwrap(), Some(Ok(0x3131)));
    });
    assert_eq!(table.in_flight(), 0);
}

/// Waiting on itself would hang.
#[test]
fn the_leaders_own_thread_goes_alone() {
    let table = table();
    let _leader = lead(&table);
    assert!(matches!(table.join(KEY), Joined::Alone));
    assert!(!table.is_followed(|key| *key == KEY));
    let _follower = follow(&table);
    assert!(table.is_followed(|key| *key == KEY));
}

/// The thread that hands the request over waits for it as the others do.
#[test]
fn a_flight_handed_to_another_thread_is_followed_by_all_who_ask() {
    let table = Arc::new(table());
    let (first, leader) = table.follow(KEY);
    let leader = leader.expect("처음 물은 쪽이 리더를 받아야 합니다");
    let (second, none) = table.follow(KEY);
    assert!(none.is_none(), "진행 중인 요청에 리더를 하나 더 냈습니다");
    assert_eq!(first.wait(Duration::from_millis(20)), None);

    let led = std::thread::spawn(move || leader.finish(&Ok(9)));
    assert_eq!(first.wait(Duration::from_secs(5)), Some(Ok(9)));
    led.join().unwrap();
    assert_eq!(second.land(), Ok(9));
    assert_eq!(table.in_flight(), 0);

    let (follower, leader) = table.follow(KEY);
    drop(leader);
    assert_eq!(
        follower.land(),
        Err(()),
        "결과 없이 끝난 요청을 기다리는 쪽이 풀려나야 합니다"
    );
}

/// A follower that joins late waits only for what is left.
#[test]
fn followers_waiting_for_one_age_give_up_together() {
    let table = table();
    let _leader = lead(&table);
    std::thread::sleep(Duration::from_millis(300));
    let follower = follow(&table);
    let asked = Instant::now();
    assert_eq!(follower.wait_until_age(Duration::from_millis(300)), None);
    assert!(
        asked.elapsed() < Duration::from_millis(150),
        "늦게 온 쪽이 자기 시간을 처음부터 다시 기다렸습니다"
    );
}

#[test]
fn a_new_key_leads_however_many_flights_are_in_the_air() {
    let table = table();
    let leaders: Vec<_> = (0..=u16::MAX)
        .map(|key| match table.join(key) {
            Joined::Leader(leader) => leader,
            _ => panic!("새 키의 요청은 리더여야 합니다"),
        })
        .collect();
    let shared = std::thread::scope(|scope| {
        scope
            .spawn(|| matches!(table.join(0), Joined::Follower(_)))
            .join()
            .unwrap()
    });
    assert!(shared, "진행 중인 요청에는 합류시켜야 합니다");
    assert_eq!(table.in_flight(), leaders.len());
}

#[test]
fn a_follower_gives_up_at_its_deadline() {
    let table = table();
    let _leader = lead(&table);
    assert_eq!(follow(&table).wait(Duration::from_millis(20)), None);
}

/// A panic while leading must not leave the followers waiting.
#[test]
fn a_leader_dropped_without_a_result_fails_its_followers() {
    let table = table();
    let leader = lead(&table);
    let follower = follow(&table);
    drop(leader);
    assert_eq!(follower.wait(Duration::ZERO), Some(Err(())));
    assert_eq!(table.in_flight(), 0);
}
