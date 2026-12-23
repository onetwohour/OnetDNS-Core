//! The Parallel strategy with every extra worker place taken. Taking them all leaves none for
//! anything else in the process, so this binary holds only this test.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use onetdns_core::workers::Extra;
use onetdns_forward::{Forwarder, Strategy};
use onetdns_proto::{Message, Name, RData, Record, RecordType};

/// Answers every query with an A record.
fn spawn_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(mut response) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(question) = response.questions.first().cloned() else {
                continue;
            };
            response.header.response = true;
            response.answers.push(Record::new(
                question.name,
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, 7)),
            ));
            let _ = sock.send_to(&response.try_encode().unwrap(), from);
        }
    });
    addr
}

#[test]
fn with_no_worker_free_the_caller_asks_the_batch_itself() {
    let _held: Vec<Extra> = std::iter::from_fn(Extra::try_new).collect();
    let forwarder = Forwarder::new(
        vec![spawn_upstream(), spawn_upstream()],
        Duration::from_secs(2),
    )
    .with_strategy(Strategy::Parallel);
    let request = Message::query(7, Name::from_str("parallel.test.").unwrap(), RecordType::A);
    let answer = forwarder
        .resolve(&request)
        .expect("빈 워커가 없을 때 호출한 스레드가 직접 묻지 않았습니다");
    assert_eq!(answer.answers.len(), 1);
}
