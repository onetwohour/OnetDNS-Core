use super::*;

fn identity(last: u8) -> ClientIdentity {
    ClientIdentity::Hardware([0, 0, 0, 0, 0, last])
}

fn kept(ended: &Ended) -> Vec<u8> {
    let mut kept: Vec<u8> = ended
        .iter()
        .map(|(identity, _)| match identity {
            ClientIdentity::Hardware(mac) => mac[5],
            ClientIdentity::Opaque(_) => unreachable!(),
        })
        .collect();
    kept.sort_unstable();
    assert_eq!(kept.len(), ended.order.len());
    kept
}

#[test]
fn the_record_that_lapses_soonest_goes_first() {
    let mut ended = Ended::default();
    for (last, until) in [(1, 30), (2, 10), (3, u64::MAX)] {
        ended.note(identity(last), End { changed: 1, until });
    }
    ended.fit(2);
    assert_eq!(
        kept(&ended),
        [1, 3],
        "가장 먼저 끝날 기록부터 내줘야 합니다"
    );

    ended.note(
        identity(1),
        End {
            changed: 2,
            until: 40,
        },
    );
    assert_eq!(
        ended.get(&identity(1)),
        Some(End {
            changed: 2,
            until: 40
        })
    );
    ended.lapse(30);
    assert_eq!(
        kept(&ended),
        [1, 3],
        "다시 적은 기록은 새 끝 시각을 따라야 합니다"
    );
    assert_eq!(ended.next_lapse(), 40);
    ended.lapse(40);
    assert_eq!(kept(&ended), [3]);
    assert_eq!(ended.next_lapse(), u64::MAX);

    ended.forget(&identity(3));
    assert!(kept(&ended).is_empty());
}

/// The lines a save adds, without a rewrite, replay to the records in memory.
#[test]
fn the_file_says_what_the_records_say() {
    let dir = onetdns_core::test_scratch::ScratchDir::new();
    let path = dir.join("ended");
    let mut ended = Ended::load(Some(path.clone()));
    let save = |ended: &mut Ended| ended.stage().unwrap().write().unwrap();
    save(&mut ended);
    let now = onetdns_core::uptime().as_secs();
    for last in 1..=6 {
        let until = now + 100 + u64::from(last);
        ended.note(identity(last), End { changed: 1, until });
    }
    save(&mut ended);
    ended.forget(&identity(6));
    ended.fit(4);
    save(&mut ended);
    let mut read: Vec<u8> = read_ended(&path)
        .unwrap()
        .unwrap()
        .into_keys()
        .map(|identity| identity.hardware().unwrap()[5])
        .collect();
    read.sort_unstable();
    assert_eq!(read, [2, 3, 4, 5], "덧붙인 줄이 메모리의 기록과 다릅니다");
    assert_eq!(kept(&ended), read);
}
