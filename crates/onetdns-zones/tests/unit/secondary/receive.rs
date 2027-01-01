use super::*;

use std::net::TcpListener;

use onetdns_core::memory::Budget;
use onetdns_core::test_sockets::deadline_accept;
use onetdns_core::test_time::WAIT;
use onetdns_proto::Record;

use crate::secondary::testing::{zone_entry, Receiving};

impl Transfers {
    pub(in crate::secondary) fn len(&self) -> usize {
        self.open()
    }
}

fn job(origin: &str, primary: SocketAddr) -> SecondaryRefreshJob {
    SecondaryRefreshJob::new(Arc::new(zone_entry(origin, primary)), true)
}

fn records(origin: &str) -> Vec<Record> {
    onetdns_authority::parse_zone(
        &format!("$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\n"),
        origin,
    )
    .unwrap()
    .axfr_records()
}

struct Asked {
    stream: TcpStream,
    query: Message,
}

impl Asked {
    fn accept(listener: &TcpListener) -> Self {
        let mut stream = deadline_accept(listener);
        let mut length = [0; 2];
        stream.read_exact(&mut length).unwrap();
        let mut wire = vec![0; u16::from_be_bytes(length).into()];
        stream.read_exact(&mut wire).unwrap();
        let query = Message::parse(&wire).unwrap();
        Self { stream, query }
    }

    fn accept_while(listener: &TcpListener, receiving: &mut Receiving) -> Self {
        let listener = listener.try_clone().unwrap();
        let accepting = std::thread::spawn(move || Self::accept(&listener));
        let limit = Instant::now() + WAIT;
        while !accepting.is_finished() {
            assert!(Instant::now() < limit, "질의를 보내지 못했습니다");
            assert!(receiving.poll().is_empty());
        }
        accepting.join().unwrap()
    }

    fn answer_with(&self, rcode: ResponseCode, answers: Vec<Record>) -> Vec<u8> {
        let mut response = Message::default();
        response.header.id = self.query.header.id;
        response.header.response = true;
        response.header.rcode = rcode.0;
        response.question.clone_from(&self.query.question);
        response.answers = answers;
        let wire = response.try_encode().unwrap();
        let length = u16::try_from(wire.len()).unwrap().to_be_bytes();
        [&length, &wire[..]].concat()
    }

    fn answer(&mut self, rcode: ResponseCode, answers: Vec<Record>) {
        let answer = self.answer_with(rcode, answers);
        self.stream.write_all(&answer).unwrap();
    }
}

#[test]
fn a_forced_axfr_ignores_the_zone_held() {
    let current = onetdns_authority::parse_zone(
        "$ORIGIN ix-forced.test.\n@ IN SOA ns admin 40 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        "ix-forced.test",
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    for (force_axfr, qtype) in [(false, 251), (true, 252)] {
        let asked = SecondaryRefreshJob {
            current_serial: Some(40),
            force_axfr,
            ..job("ix-forced.test", primary)
        };
        receiving.start(asked, Some(current.clone())).unwrap();
        let transfer = receiving.transfers.slots.last().unwrap().as_ref().unwrap();
        assert_eq!(
            transfer.request.query.asked().qtype,
            onetdns_proto::RecordType(qtype)
        );
        assert_eq!(
            transfer.current.is_none(),
            force_axfr,
            "기준 영역을 버려야 응답 해석도 AXFR 경로로 갑니다"
        );
    }
}

#[test]
fn a_connection_is_watched_for_its_next_step_until_it_falls_silent() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    assert_eq!(receiving.transfers.wake_at(), None);
    receiving.start(job("watched.test", primary), None).unwrap();
    let interest = |receiving: &Receiving| {
        let transfer = receiving.transfers.slots[0].as_ref();
        transfer.unwrap().interest()
    };
    assert_eq!(interest(&receiving), Interest::Write);
    assert_eq!(receiving.transfers.wake_at(), Some(receiving.now + WAIT));

    let mut asked = Asked::accept_while(&listener, &mut receiving);
    assert_eq!(
        interest(&receiving),
        Interest::Read,
        "질의를 모두 보낸 뒤에는 답을 기다립니다"
    );
    assert!(receiving.poll().is_empty());
    assert!(
        receiving.ready.is_empty(),
        "답이 오기 전에는 깨어나지 않습니다"
    );
    asked.answer(ResponseCode::NoError, records("watched.test"));
    assert!(matches!(receiving.next(), Ended::Received(_)));
    assert_eq!(receiving.transfers.len(), 0);
}

/// The transfer in the first slot has read as many bytes of its frame.
fn wait_to_read(receiving: &mut Receiving, bytes: usize) {
    let limit = Instant::now() + WAIT;
    let read = |receiving: &Receiving| {
        let transfer = receiving.transfers.slots[0].as_ref();
        transfer.unwrap().length_and_wire_read
    };
    while read(receiving) != bytes {
        assert!(Instant::now() < limit, "바이트를 읽지 못했습니다");
        assert!(receiving.poll().is_empty());
    }
}

#[test]
fn a_primary_that_falls_silent_loses_the_transfer() {
    const TICK: Duration = Duration::from_nanos(1);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    receiving.start(job("silent.test", primary), None).unwrap();
    let mut asked = Asked::accept_while(&listener, &mut receiving);
    receiving.now += WAIT / 2;
    asked.stream.write_all(&[0]).unwrap();
    wait_to_read(&mut receiving, 1);
    receiving.now += WAIT - TICK;
    assert!(
        receiving.poll().is_empty(),
        "마지막 바이트를 받은 때부터 기다립니다"
    );
    receiving.now += TICK;
    let ended = receiving.poll();
    let [Ended::Failed(_, error)] = &ended[..] else {
        panic!("조용한 프라이머리를 계속 기다립니다");
    };
    assert!(error.contains("Timed out"), "{error}");
    assert_eq!(receiving.transfers.len(), 0);
}

#[test]
fn a_transfer_goes_on_for_as_long_as_bytes_keep_coming() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    receiving.start(job("slow.test", primary), None).unwrap();
    let mut asked = Asked::accept_while(&listener, &mut receiving);
    let answer = asked.answer_with(ResponseCode::NoError, records("slow.test"));
    let (last, first) = answer.split_last().unwrap();
    for (read, byte) in (1..).zip(first) {
        asked.stream.write_all(&[*byte]).unwrap();
        wait_to_read(&mut receiving, read);
        receiving.now += WAIT - Duration::from_nanos(1);
    }
    asked.stream.write_all(&[*last]).unwrap();
    assert!(matches!(receiving.next(), Ended::Received(_)));
}

#[test]
fn each_message_is_charged_its_slot_as_well_as_its_bytes() {
    const MESSAGES: usize = 64;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    receiving
        .start(job("messages.test", primary), None)
        .unwrap();
    let budget = Arc::new(Budget::new(MESSAGES * 12));
    receiving.transfers.slots[0].as_mut().unwrap().share = Share::new(budget.clone());
    let mut asked = Asked::accept_while(&listener, &mut receiving);
    let messages: Vec<u8> = (0..MESSAGES)
        .flat_map(|_| [0, 12].into_iter().chain([0; 12]))
        .collect();
    asked.stream.write_all(&messages).unwrap();
    let Ended::Failed(_, error) = receiving.next() else {
        panic!("닫는 SOA 없이 예산을 넘긴 전송을 받았습니다");
    };
    assert_eq!(error, budget::no_room());
    assert_eq!(budget.used(), 0, "끝난 전송이 몫을 계속 쥡니다");
}

#[test]
fn a_turn_reads_one_message_of_each_transfer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    receiving.start(job("turns.test", primary), None).unwrap();
    let mut asked = Asked::accept_while(&listener, &mut receiving);
    for record in records("turns.test") {
        asked.answer(ResponseCode::NoError, vec![record]);
    }
    let limit = Instant::now() + WAIT;
    let mut read = 0;
    while read < 2 {
        assert!(Instant::now() < limit, "메시지를 읽지 못했습니다");
        assert!(receiving.poll().is_empty());
        let transfer = receiving.transfers.slots[0].as_ref().unwrap();
        assert!(transfer.messages.len() <= read + 1);
        read = transfer.messages.len();
    }
    assert!(matches!(receiving.next(), Ended::Received(_)));
}

#[test]
fn a_transfer_turned_away_waits_for_the_others_of_its_primary() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    let room = |receiving: &mut Receiving| receiving.transfers.room(primary, 100, 1);
    assert_eq!(
        room(&mut receiving),
        1,
        "첫 답이 오기 전에는 하나만 묻습니다"
    );
    receiving.start(job("first.test", primary), None).unwrap();
    assert_eq!(room(&mut receiving), 0);
    let mut first = Asked::accept_while(&listener, &mut receiving);
    let all = records("first.test");
    first.answer(ResponseCode::NoError, vec![all[0].clone()]);
    let limit = Instant::now() + WAIT;
    while receiving.transfers.take_touched().is_empty() {
        assert!(Instant::now() < limit, "첫 답이 오지 않았습니다");
        assert!(receiving.poll().is_empty());
    }
    assert!(room(&mut receiving) > 0);

    receiving.start(job("second.test", primary), None).unwrap();
    let mut second = Asked::accept_while(&listener, &mut receiving);
    second.answer(ResponseCode::ServFail, Vec::new());
    let Ended::TurnedAway(turned_away, serial) = receiving.next() else {
        panic!("다른 전송이 끝나기를 기다리지 않습니다");
    };
    assert_eq!(serial, Some(1));
    assert_eq!(
        room(&mut receiving),
        0,
        "프라이머리가 한꺼번에 보내는 수를 넘겨 다시 묻지 않습니다"
    );

    first.answer(ResponseCode::NoError, all[1..].to_vec());
    assert!(matches!(receiving.next(), Ended::Received(_)));
    assert_eq!(room(&mut receiving), 1, "자리가 나면 다시 묻습니다");
    receiving.start(turned_away, None).unwrap();
    let mut alone = Asked::accept_while(&listener, &mut receiving);
    alone.answer(ResponseCode::ServFail, Vec::new());
    assert!(
        matches!(receiving.next(), Ended::Received(_)),
        "혼자 물어도 거절하면 그 영역을 보내지 못하는 것입니다"
    );
}

#[test]
fn a_transfer_cut_short_is_tried_again_after_the_others() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    receiving.start(job("open.test", primary), None).unwrap();
    let open = Asked::accept_while(&listener, &mut receiving);

    receiving.start(job("cut.test", primary), None).unwrap();
    drop(Asked::accept_while(&listener, &mut receiving));
    let Ended::TurnedAway(cut, _) = receiving.next() else {
        panic!("다른 전송이 끝나기를 기다리지 않습니다");
    };

    receiving.start(job("refused.test", primary), None).unwrap();
    let mut refused = Asked::accept_while(&listener, &mut receiving);
    refused.answer(ResponseCode::Refused, Vec::new());
    assert!(
        matches!(receiving.next(), Ended::Received(_)),
        "받지 못하게 막은 프라이머리는 다시 물어도 거절합니다"
    );

    receiving.start(job("broken.test", primary), None).unwrap();
    let mut broken = Asked::accept_while(&listener, &mut receiving);
    broken.answer(ResponseCode::NoError, records("broken.test").split_off(1));
    let Ended::Failed(job, _) = receiving.next() else {
        panic!("틀린 답은 다시 물어도 같습니다");
    };
    assert_eq!(job.entry.name.to_ascii_lower(), "broken.test");

    drop(open);
    let Ended::Failed(..) = receiving.next() else {
        panic!("혼자 물어도 끊으면 받을 수 없는 것입니다");
    };
    receiving.start(cut, None).unwrap();
    let mut alone = Asked::accept_while(&listener, &mut receiving);
    alone.answer(ResponseCode::NoError, records("cut.test"));
    assert!(matches!(receiving.next(), Ended::Received(_)));
}

#[test]
fn a_transfer_left_silent_is_tried_again_after_the_others() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    receiving.start(job("one.test", primary), None).unwrap();
    receiving.start(job("two.test", primary), None).unwrap();
    let limit = Instant::now() + WAIT;
    let is_asking = |slot: &Option<Transfer>| slot.as_ref().unwrap().interest() == Interest::Write;
    while receiving.transfers.slots.iter().any(is_asking) {
        assert!(Instant::now() < limit, "질의를 보내지 못했습니다");
        assert!(receiving.poll().is_empty());
    }
    receiving.now += WAIT;
    assert!(matches!(
        receiving.poll()[..],
        [Ended::TurnedAway(..), Ended::Failed(..)]
    ));
}

#[test]
fn a_primary_is_asked_for_one_more_after_as_many_as_it_took_at_once() {
    let mut primary = Primary {
        open: 3,
        ..Default::default()
    };
    primary.received();
    assert_eq!(primary.most_open, None);
    primary.turned_away();
    let most: Vec<_> = (0..8)
        .map(|_| {
            primary.received();
            primary.most_open.unwrap()
        })
        .collect();
    assert_eq!(most, [3, 3, 4, 4, 4, 4, 5, 5]);
}

#[test]
fn a_primary_that_stalls_leaves_sockets_to_the_others() {
    let silent = "192.0.2.53:53".parse().unwrap();
    let mut receiving = Receiving::new(WAIT);
    let transfers = &mut receiving.transfers;
    assert_eq!(
        transfers.room(silent, 1, usize::MAX),
        1,
        "프라이머리가 소켓보다 많아도 하나는 물을 수 있습니다"
    );
    let primary = transfers.primaries.get_mut(&silent).unwrap();
    primary.open = 1;
    for _ in 0..3 {
        primary.unanswered.departed();
        primary.unanswered.landed(Some(WAIT));
    }
    assert_eq!(transfers.room(silent, 100, usize::MAX), 0);
    let primary = transfers.primaries.get_mut(&silent).unwrap();
    for _ in 0..3 {
        primary.unanswered.departed();
        primary.unanswered.landed(Some(Duration::from_millis(1)));
    }
    assert_eq!(
        transfers.room(silent, 100, 1),
        6,
        "답 하나마다 하나씩 더 묻고, 그 밖에는 기다리게 하지 않습니다"
    );
}

#[test]
fn transfers_that_end_at_once_widen_the_window_too() {
    let primary = "192.0.2.53:53".parse().unwrap();
    let mut receiving = Receiving::new(WAIT);
    let transfers = &mut receiving.transfers;
    let mut asked = 1;
    for _ in 0..4 {
        assert_eq!(transfers.room(primary, 100, 1), asked);
        let window = &mut transfers.primaries.get_mut(&primary).unwrap().unanswered;
        (0..asked).for_each(|_| window.departed());
        (0..asked).for_each(|_| window.landed(Some(Duration::from_millis(1))));
        asked *= 2;
    }
}

#[test]
fn transfers_leave_half_the_sockets_to_the_resolver() {
    let primary = "192.0.2.53:53".parse().unwrap();
    let mut receiving = Receiving::new(WAIT);
    let transfers = &mut receiving.transfers;
    transfers.room(primary, 1, 1);
    let asked = transfers.primaries.get_mut(&primary).unwrap();
    asked.open = 1;
    for _ in 0..upstream::limit() {
        asked.unanswered.departed();
        asked.unanswered.landed(Some(WAIT));
    }
    let room = transfers.room(primary, upstream::limit(), 1);
    assert!((1..=upstream::limit() / 2).contains(&room), "{room}");
}

#[test]
fn a_transfer_that_cannot_start_takes_no_slot() {
    let mut receiving = Receiving::new(WAIT);
    let mut entry = zone_entry("signed.test", "127.0.0.1:53".parse().unwrap());
    entry.tsig_key = Some("missing.test".into());
    let unsigned = SecondaryRefreshJob::new(Arc::new(entry), true);
    let error = receiving.start(unsigned, None).unwrap_err();
    assert!(error.contains("TSIG key"), "{error}");
    assert_eq!(receiving.transfers.len(), 0);
}

#[test]
fn a_zone_no_longer_wanted_ends_its_transfer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let primary = listener.local_addr().unwrap();
    let mut receiving = Receiving::new(WAIT);
    receiving.start(job("gone.test", primary), None).unwrap();
    receiving.transfers.retain(|_| true);
    assert_eq!(receiving.transfers.len(), 1);
    receiving.transfers.retain(|_| false);
    assert_eq!(receiving.transfers.len(), 0);
    assert_eq!(
        receiving.transfers.room(primary, 1, 1),
        1,
        "그만둔 전송은 자리를 돌려줍니다"
    );
    assert!(receiving.transfers.take_touched().contains(&primary));
}
