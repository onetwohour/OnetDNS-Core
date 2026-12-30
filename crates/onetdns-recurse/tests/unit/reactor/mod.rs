use super::*;

use std::net::Ipv4Addr;
use std::time::Duration;

use onetdns_proto::{DnsClass, Header, Question, RData, ResponseCode};

mod failover;
mod parity;

const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);

fn answers_target(msg: &Message) -> bool {
    msg.answers
        .iter()
        .any(|record| matches!(record.rdata, RData::A(ip) if ip == TARGET))
}

fn submit(reactor: &mut Reactor, recursor: &Recursor, name: &Name) {
    assert!(matches!(
        reactor.submit(
            recursor,
            name.clone(),
            RecordType::A,
            1,
            Instant::now(),
            false
        ),
        SubmitOutcome::Accepted
    ));
}

impl Reactor<'_> {
    /// Runs until queries complete, and returns those; none once nothing is left to wait for.
    pub(crate) fn run(&mut self, r: &Recursor) -> Vec<Completion> {
        let give_up = Instant::now() + Duration::from_secs(10);
        let (mut ready, mut out) = (Vec::new(), Vec::new());
        loop {
            let now = Instant::now();
            self.advance(r, &ready, now, &mut out);
            if !out.is_empty() || self.live() == 0 {
                return out;
            }
            assert!(now < give_up, "해석이 10초 안에 끝나지 않았습니다");
            let wake = self.next_wake().map_or(give_up, |at| at.min(give_up));
            self.poller
                .wait(&mut ready, Some(wake.saturating_duration_since(now)))
                .unwrap();
        }
    }
}

fn spawn_mock_authority() -> SocketAddr {
    spawn_mock_authority_forging_ad(false)
}

fn spawn_mock_authority_forging_ad(forge_ad: bool) -> SocketAddr {
    spawn_mock_answering(
        forge_ad,
        std::net::Ipv4Addr::new(192, 0, 2, 7),
        Duration::ZERO,
    )
}

/// Answers every query authoritatively with `address`, after `delay`.
fn spawn_mock_answering(
    forge_ad: bool,
    address: std::net::Ipv4Addr,
    delay: Duration,
) -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            std::thread::sleep(delay);
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    authoritative: true,
                    authentic_data: forge_ad,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;
            resp.answers
                .push(Record::new(q.name.clone(), 60, RData::A(address)));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

#[test]
fn reactor_completes_and_merges_via_public_api() {
    let root = spawn_mock_authority();
    let recursor = Recursor::new(vec![root], Duration::from_millis(800))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let qname = Name::from_str("example.").unwrap();
    let now = Instant::now();

    assert!(matches!(
        reactor.submit(&recursor, qname.clone(), RecordType::A, 1, now, false),
        SubmitOutcome::Accepted
    ));
    assert!(matches!(
        reactor.submit(&recursor, qname.clone(), RecordType::A, 2, now, false),
        SubmitOutcome::Merged
    ));
    assert!(matches!(
        reactor.submit(&recursor, qname, RecordType::A, 3, now, false),
        SubmitOutcome::Merged
    ));
    assert_eq!(reactor.live(), 1, "단일비행이면 세션은 하나");

    let mut tokens: Vec<Token> = Vec::new();
    for done in reactor.run(&recursor) {
        let Completion::Answer(token, msg) = done else {
            panic!("합친 질의 가운데 답을 받지 못한 것이 있다");
        };
        assert_eq!(msg.answers.len(), 1);
        assert!(matches!(msg.answers[0].rdata, RData::A(_)));
        tokens.push(token);
    }
    tokens.sort_unstable();
    assert_eq!(tokens, vec![1, 2, 3], "리더+팔로워 전원 완료 통지");
    assert_eq!(reactor.live(), 0);
    assert_eq!(reactor.merged, 2);
    assert_eq!(reactor.completed, 3);
}

#[test]
fn reactor_refuses_checking_disabled_only_when_cd_is_honored() {
    let root = spawn_mock_authority();
    let qname = Name::from_str("example.").unwrap();

    let ignoring = Recursor::new(vec![root], Duration::from_millis(200))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut lane = Reactor::new(&poller);
    assert!(
        matches!(
            lane.submit(
                &ignoring,
                qname.clone(),
                RecordType::A,
                1,
                Instant::now(),
                false
            ),
            SubmitOutcome::Accepted
        ),
        "CD=0은 그대로 받는다"
    );
    assert!(
        matches!(
            lane.submit(
                &ignoring,
                qname.clone(),
                RecordType::A,
                2,
                Instant::now(),
                true
            ),
            SubmitOutcome::Merged
        ),
        "ignore_cd=true면 CD=1도 동기 경로와 의미가 같아 레인이 받는다"
    );

    let honoring = Recursor::new(vec![root], Duration::from_millis(200))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()])
        .with_ignore_cd(false);
    let mut guarded = Reactor::new(&poller);
    assert!(
        matches!(
            guarded.submit(&honoring, qname, RecordType::A, 3, Instant::now(), true),
            SubmitOutcome::Rejected
        ),
        "CD를 존중하는 구성에서 CD=1은 거절한다"
    );
    assert_eq!(guarded.live(), 0, "거절된 제출은 세션을 만들지 않는다");
}

#[test]
fn new_resolutions_take_half_the_slots_their_sockets_allow() {
    let root = spawn_mock_authority();
    let recursor = Recursor::new(vec![root], Duration::from_millis(200))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    reactor.set_sockets(4);
    let submit = |reactor: &mut Reactor, token, name: &str| {
        reactor.submit(
            &recursor,
            Name::from_str(name).unwrap(),
            RecordType::A,
            token,
            Instant::now(),
            false,
        )
    };

    assert!(matches!(
        submit(&mut reactor, 1, "a.example."),
        SubmitOutcome::Accepted
    ));
    assert!(matches!(
        submit(&mut reactor, 2, "b.example."),
        SubmitOutcome::Accepted
    ));
    assert!(
        matches!(submit(&mut reactor, 3, "c.example."), SubmitOutcome::Full),
        "나머지 슬롯은 자식 몫이다"
    );

    reactor.set_sockets(6);
    assert!(
        matches!(
            submit(&mut reactor, 4, "d.example."),
            SubmitOutcome::Accepted
        ),
        "몫이 늘면 바로 더 받는다"
    );
}

#[test]
fn a_share_below_one_resolution_still_takes_one_at_a_time() {
    let root = spawn_mock_authority();
    let recursor = Recursor::new(vec![root], Duration::from_millis(200))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    reactor.set_sockets(1);
    let mut submit = |token, name: &str| {
        reactor.submit(
            &recursor,
            Name::from_str(name).unwrap(),
            RecordType::A,
            token,
            Instant::now(),
            false,
        )
    };

    assert!(matches!(submit(1, "a.example."), SubmitOutcome::Accepted));
    assert!(
        matches!(submit(2, "b.example."), SubmitOutcome::Full),
        "남은 슬롯은 그 해석의 자식 몫이다"
    );
}

fn spawn_mock_authority_injecting_extras() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    authoritative: true,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;
            resp.answers.push(Record::new(
                q.name.clone(),
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            ));

            resp.answers.push(Record::new(
                Name::from_str("bank.test.").unwrap(),
                60,
                RData::A(std::net::Ipv4Addr::new(198, 51, 100, 66)),
            ));
            resp.authorities.push(Record::new(
                Name::from_str("unrelated.test.").unwrap(),
                60,
                RData::Ns(Name::from_str("ns.evil.test.").unwrap()),
            ));
            resp.additionals.push(Record::new(
                Name::from_str("ns.evil.test.").unwrap(),
                60,
                RData::A(std::net::Ipv4Addr::new(198, 51, 100, 67)),
            ));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

#[test]
fn reactor_strips_unrelated_records_like_sync_path() {
    let root = spawn_mock_authority_injecting_extras();
    let recursor = Recursor::new(vec![root], Duration::from_millis(800))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let qname = Name::from_str("example.").unwrap();

    let sync = recursor
        .resolve(&qname, RecordType::A)
        .expect("동기 해석 성공");
    assert_eq!(sync.answers.len(), 1, "동기: 질의한 RRset만 남는다");
    assert!(sync.authorities.is_empty(), "동기: 권한 구획을 비운다");
    assert!(sync.additionals.is_empty(), "동기: OPT 외 부가를 버린다");

    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    assert!(matches!(
        reactor.submit(&recursor, qname, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    let msg = drive_one(&mut reactor, &recursor).expect("리액터 응답");

    assert_eq!(
        msg.answers.len(),
        sync.answers.len(),
        "리액터가 무관한 답변 레코드를 흘렸다: {:?}",
        msg.answers
            .iter()
            .map(|r| r.name.to_ascii_lower())
            .collect::<Vec<_>>()
    );
    assert!(
        msg.authorities.is_empty(),
        "리액터가 권한 구획을 흘렸다: {:?}",
        msg.authorities
            .iter()
            .map(|r| r.name.to_ascii_lower())
            .collect::<Vec<_>>()
    );
    assert!(
        msg.additionals.is_empty(),
        "리액터가 부가 구획을 흘렸다: {:?}",
        msg.additionals
            .iter()
            .map(|r| r.name.to_ascii_lower())
            .collect::<Vec<_>>()
    );
}

fn authority_reply(req: &Message, truncated: bool, with_answer: bool) -> Vec<u8> {
    let q = req.questions[0].clone();
    let mut resp = Message {
        header: Header {
            id: req.header.id,
            response: true,
            authoritative: true,
            truncated,
            ..Default::default()
        },
        questions: vec![Question {
            name: q.name.clone(),
            qtype: q.qtype,
            qclass: DnsClass::IN,
        }],
        ..Default::default()
    };
    resp.header.rcode = ResponseCode::NoError.0;
    if with_answer {
        resp.answers.push(Record::new(
            q.name.clone(),
            60,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        ));
    }
    resp.try_encode().unwrap()
}

fn spawn_mock_authority_replying(reply: fn(&Message) -> Vec<u8>) -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            if req.questions.is_empty() {
                continue;
            }
            let _ = sock.send_to(&reply(&req), from);
        }
    });
    addr
}

#[test]
fn reactor_rejects_while_authority_tcp_switch_is_on() {
    let root: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let switch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let recursor = Recursor::new(vec![root], Duration::from_millis(200))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()])
        .with_authority_tcp(switch.clone());
    let qname = Name::from_str("example.").unwrap();
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    assert!(matches!(
        reactor.submit(
            &recursor,
            qname.clone(),
            RecordType::A,
            1,
            Instant::now(),
            false
        ),
        SubmitOutcome::Rejected
    ));
    switch.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        reactor.submit(&recursor, qname, RecordType::A, 2, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
}

#[test]
fn reactor_hands_truncated_response_to_sync_path() {
    assert_handed_to_sync_path(spawn_mock_authority_replying(|req| {
        authority_reply(req, true, true)
    }));
}

#[test]
/// This reply fails the usable-for-iteration check. Unless truncation is checked first, the
/// exchange waits out its timeout and fails.
fn reactor_hands_empty_truncated_response_to_sync_path() {
    assert_handed_to_sync_path(spawn_mock_authority_replying(|req| {
        authority_reply(req, true, false)
    }));
}

#[test]
fn reactor_hands_reply_cut_without_tc_to_sync_path() {
    assert_handed_to_sync_path(spawn_mock_authority_replying(|req| {
        let full = authority_reply(req, false, true);
        full[..full.len() - 3].to_vec()
    }));
}

fn assert_handed_to_sync_path(root: SocketAddr) {
    let recursor = Recursor::new(vec![root], Duration::from_millis(500))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let qname = Name::from_str("example.").unwrap();

    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    assert!(matches!(
        reactor.submit(&recursor, qname, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));

    match reactor.run(&recursor).pop() {
        Some(Completion::Retry(token)) => assert_eq!(token, 1),
        Some(Completion::Answer(_, m)) => panic!(
            "절단된 응답을 최종 답으로 반환했다: truncated={}, answers={}",
            m.header.truncated,
            m.answers.len()
        ),
        Some(Completion::Fail(..)) => {
            panic!("동기 경로가 TCP로 성공할 응답을 SERVFAIL로 종결했다")
        }
        None => panic!("완료 통지가 없다"),
    }
}

#[test]
/// A target in another family must reopen the socket.
fn reactor_reaches_ipv6_authority_like_sync_path() {
    let sock = onetdns_core::udp::bind((std::net::Ipv6Addr::LOCALHOST, 0)).expect("v6 mock bind");
    let root = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    authoritative: true,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;
            resp.answers.push(Record::new(
                q.name.clone(),
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            ));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });

    let recursor = Recursor::new(vec![root], Duration::from_millis(800))
        .with_server_acl(vec![], vec!["::1/128".parse().unwrap()]);
    let qname = Name::from_str("example.").unwrap();
    assert!(
        recursor.resolve(&qname, RecordType::A).is_ok(),
        "동기 경로는 IPv6 권한 서버를 푼다"
    );

    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    assert!(matches!(
        reactor.submit(&recursor, qname, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    let msg = drive_one(&mut reactor, &recursor).expect("리액터도 IPv6 서버를 풀어야 한다");
    assert_eq!(msg.answers.len(), 1);
}

#[test]
/// A child that took a fresh deadline would stretch the chain without bound.
fn reactor_bounds_total_wall_time_of_a_glueless_chain() {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let root = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let mut serial = 0u32;
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let lower = q.name.to_ascii_lower();

            if lower.ends_with("deep") {
                continue;
            }
            let next = if lower.ends_with("chain") {
                "deep"
            } else {
                "chain"
            };
            serial += 1;
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;
            for index in 0..8u32 {
                let child = Name::from_str(&format!("ns{index}.z{serial}.{next}.")).unwrap();
                resp.authorities
                    .push(Record::new(q.name.clone(), 3600, RData::Ns(child)));
            }
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });

    let budget = Duration::from_millis(900);
    let recursor = Recursor::new(vec![root], budget)
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let started = Instant::now();
    assert!(matches!(
        reactor.submit(
            &recursor,
            Name::from_str("victim.slow.").unwrap(),
            RecordType::A,
            1,
            started,
            false,
        ),
        SubmitOutcome::Accepted
    ));

    reactor.run(&recursor);
    assert!(
        started.elapsed() < budget * 4,
        "글루 없는 연쇄가 예산 {budget:?}의 4배 안에 끝나지 않았다. 자식이 데드라인을 물려받지 않는다"
    );
}

#[test]
fn reactor_bounds_glueless_ns_chain_depth() {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let root = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let mut serial = 0u32;
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            serial += 1;
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;

            let child = Name::from_str(&format!("ns{serial}.chain.")).unwrap();
            resp.authorities.push(Record::new(
                Name::from_str("chain.").unwrap(),
                3600,
                RData::Ns(child),
            ));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });

    let recursor = Recursor::new(vec![root], Duration::from_millis(1500))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    assert!(matches!(
        reactor.submit(
            &recursor,
            Name::from_str("victim.chain.").unwrap(),
            RecordType::A,
            1,
            Instant::now(),
            false,
        ),
        SubmitOutcome::Accepted
    ));

    reactor.run(&recursor);
    // The table grows by a slot only when all are taken.
    let peak = reactor.slots.len();
    assert!(
        peak <= 65,
        "글루 없는 NS 연쇄에서 살아 있는 슬롯이 {peak}개까지 늘었다. 깊이 예산이 없다"
    );
    assert!(
        peak <= reactor.slot_max(),
        "슬롯 총합이 자식 몫까지 합한 상한을 넘었다: {peak}"
    );
}

#[test]
/// Every referral names eight servers in a new zone without glue, and finding any one's address
/// meets another such referral, so the children multiply as in NXNSAttack.
fn reactor_bounds_total_queries_like_sync_path() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let root = sock.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let serial = counter.fetch_add(1, Ordering::Relaxed);
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    ..Default::default()
                },
                questions: vec![q.clone()],
                ..Default::default()
            };
            for index in 0..8 {
                let server = Name::from_str(&format!("ns{index}.tld{serial}.")).unwrap();
                resp.authorities
                    .push(Record::new(q.name.clone(), 3600, RData::Ns(server)));
            }
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });

    let recursor = Recursor::new(vec![root], Duration::from_secs(1))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str("victim.attack.").unwrap();
    assert!(matches!(
        reactor.submit(&recursor, name, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    let completion = reactor.run(&recursor).pop();

    // Children run one at a time, so the query that used the budget up was answered before the
    // failure, and the mock has counted it.
    let asked = asked.load(Ordering::Relaxed);
    assert!(
        matches!(
            completion,
            Some(Completion::Fail(1, crate::RecurseError::TooManyQueries))
        ),
        "질의 예산을 다 쓴 해석이 그 실패로 끝나지 않았다(질의 {asked}회)"
    );
    assert_eq!(
        asked,
        crate::MAX_TOTAL_QUERIES,
        "해석 트리 전체가 물은 수가 동기 경로의 질의 예산과 다르다"
    );
}

#[test]
/// A key fetch can outlive the query that started it, so a budget is reused only once the last
/// session holding it has ended.
fn a_query_budget_is_not_reused_while_a_session_holds_it() {
    let budgets = Budgets::default();
    let deadline = Instant::now();
    let root = QueryBudget::new(&budgets, deadline);
    let child = root.clone();
    drop(root);
    let next = QueryBudget::new(&budgets, deadline);
    while child.take_query() {}
    assert!(next.take_query(), "세션이 쥔 예산을 새 질의에 넘겼다");
    drop(child);
    let reused = QueryBudget::new(&budgets, deadline);
    assert!(
        reused.take_query(),
        "다시 쓰는 예산을 처음 값으로 되돌리지 않았다"
    );
}

#[test]
/// Names of a referral are resolved one at a time until one gives an address, however many come
/// before it. Here only the last name has one.
fn reactor_resolves_glueless_names_until_one_has_an_address() {
    const NAMES: usize = 13;
    let target = std::net::Ipv4Addr::new(192, 0, 2, 9);

    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let root = sock.local_addr().unwrap();
    let last = format!("ns{}.other", NAMES - 1);
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        // Once the last name has its address, this mock also serves `example.` from it.
        let mut delegated = false;
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    authoritative: true,
                    ..Default::default()
                },
                questions: vec![q.clone()],
                ..Default::default()
            };
            let asked = q.name.to_ascii_lower();
            let address = if asked.ends_with("other") {
                delegated |= asked == last && q.qtype == RecordType::A;
                (asked == last).then_some(std::net::Ipv4Addr::LOCALHOST)
            } else if delegated {
                Some(target)
            } else {
                resp.header.authoritative = false;
                let zone = Name::from_str("example.").unwrap();
                for index in 0..NAMES {
                    let server = Name::from_str(&format!("ns{index}.other.")).unwrap();
                    resp.authorities
                        .push(Record::new(zone.clone(), 3600, RData::Ns(server)));
                }
                None
            };
            if let Some(ip) = address.filter(|_| q.qtype == RecordType::A) {
                resp.answers.push(Record::new(q.name, 60, RData::A(ip)));
            }
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });

    let recursor = Recursor::new(vec![root], Duration::from_secs(1))
        .with_port(root.port())
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str("www.example.").unwrap();
    assert!(matches!(
        reactor.submit(&recursor, name, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    match reactor.run(&recursor).pop() {
        Some(Completion::Answer(_, msg)) => assert!(
            msg.answers
                .iter()
                .any(|record| matches!(record.rdata, RData::A(ip) if ip == target)),
            "마지막 네임서버 이름으로 받은 답이 아니다: {msg:?}"
        ),
        Some(Completion::Fail(_, error)) => {
            panic!("주소가 있는 이름을 풀기 전에 해석을 실패로 끝냈다: {error:?}")
        }
        Some(Completion::Retry(_)) => panic!("남은 네임서버 이름을 동기 경로로 넘겼다"),
        None => panic!("완료 통지가 없다"),
    }
}

#[test]
fn a_timeout_past_what_the_clock_holds_still_resolves() {
    let root = spawn_mock_authority();
    let recursor = Recursor::new(vec![root], Duration::MAX)
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str("example.").unwrap();
    assert!(matches!(
        reactor.submit(&recursor, name, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    assert!(
        matches!(reactor.run(&recursor).pop(), Some(Completion::Answer(..))),
        "시계가 담지 못하는 시간 제한으로는 답을 받지 못했습니다"
    );
}

#[test]
fn reactor_shares_one_deadline_across_the_alias_chain() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const HOP_DELAY: Duration = Duration::from_millis(100);

    const SESSION_BUDGET: Duration = Duration::from_millis(300);

    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let root = sock.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = served.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let mut serial = 0u32;
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            serial += 1;
            counter.fetch_add(1, Ordering::Relaxed);
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    authoritative: true,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;

            let target = Name::from_str(&format!("hop{serial}.chain.")).unwrap();
            resp.answers
                .push(Record::new(q.name.clone(), 60, RData::Cname(target)));
            std::thread::sleep(HOP_DELAY);
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });

    let recursor = Recursor::new(vec![root], SESSION_BUDGET)
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()])
        .with_cname_limit(40);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let started = Instant::now();
    assert!(matches!(
        reactor.submit(
            &recursor,
            Name::from_str("victim.chain.").unwrap(),
            RecordType::A,
            1,
            started,
            false,
        ),
        SubmitOutcome::Accepted
    ));

    assert!(!reactor.run(&recursor).is_empty(), "완료 통지가 없다");
    let elapsed = started.elapsed();
    let hops = served.load(Ordering::Relaxed);

    assert!(
        elapsed < Duration::from_millis(1500),
        "별칭 연쇄가 세션 데드라인을 넘겨 {elapsed:?} 동안 슬롯을 쥐었다"
    );
    assert!(
        hops <= 8,
        "별칭 홉마다 예산이 되살아나 업스트림으로 {hops}번 나갔다"
    );
}

#[test]
fn reactor_counts_dname_hops_against_the_dname_limit() {
    const HOPS: usize = 3;

    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let root = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let mut given = 0usize;
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    authoritative: true,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;
            let labels = q.name.num_labels();
            if q.qtype == RecordType::NS {
                let ns = Name::from_str("ns.chain.").unwrap();
                resp.authorities
                    .push(Record::new(q.name.clone(), 3600, RData::Ns(ns.clone())));
                resp.additionals.push(Record::new(
                    ns,
                    3600,
                    RData::A(std::net::Ipv4Addr::LOCALHOST),
                ));
                resp.header.authoritative = false;
            } else if labels >= 3 && given < HOPS {
                given += 1;
                let owner = q.name.suffix(labels - 1);
                let target = Name::from_str(&format!("d{given}.chain.")).unwrap();
                resp.answers
                    .push(Record::new(owner, 60, RData::Dname(target)));
            } else {
                resp.answers.push(Record::new(
                    q.name.clone(),
                    60,
                    RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                ));
            }
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });

    let recursor = Recursor::new(vec![root], Duration::from_millis(800))
        .with_port(root.port())
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()])
        .with_cname_limit(1)
        .with_dname_limit(8);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    assert!(matches!(
        reactor.submit(
            &recursor,
            Name::from_str("x.a.chain.").unwrap(),
            RecordType::A,
            1,
            Instant::now(),
            false,
        ),
        SubmitOutcome::Accepted
    ));

    match reactor.run(&recursor).pop() {
        Some(Completion::Answer(_, msg)) => {
            assert!(
                msg.answers.iter().any(|rec| rec.rtype == RecordType::DNAME),
                "DNAME RRset이 답변에 누적돼야 한다"
            );
        }
        Some(Completion::Fail(_, e)) => {
            panic!("DNAME 홉 {HOPS}개는 DNAME 한도(8) 안인데 거절됐다: {e:?}")
        }
        Some(Completion::Retry(_)) => panic!("DNAME 연쇄가 동기 경로로 반송됐다"),
        None => panic!("완료 통지가 없다"),
    }
}

#[test]
fn reactor_refuses_internal_delegation_like_sync_path() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let root = sock.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((_, _from)) = sock.recv_from(&mut buf) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });

    let recursor = Recursor::new(vec![root], Duration::from_millis(400));
    let qname = Name::from_str("example.").unwrap();
    assert!(
        matches!(
            recursor.resolve(&qname, RecordType::A),
            Err(crate::RecurseError::NoReachableNs)
        ),
        "동기 경로는 내부 주소를 정책으로 거부한다(시간 초과가 아니라)"
    );

    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let outcome = reactor.submit(&recursor, qname, RecordType::A, 1, Instant::now(), false);
    if matches!(outcome, SubmitOutcome::Accepted) {
        assert!(
            drive_one(&mut reactor, &recursor).is_none(),
            "레인도 내부 주소로는 답을 만들 수 없다"
        );
    }

    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        seen.load(Ordering::Relaxed),
        0,
        "두 경로 어느 쪽도 내부 주소로 패킷을 보내면 안 된다"
    );
}

fn spawn_mock_authority_with_alias() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = Message {
                header: Header {
                    id: req.header.id,
                    response: true,
                    authoritative: true,
                    ..Default::default()
                },
                questions: vec![Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            resp.header.rcode = ResponseCode::NoError.0;
            let rdata = match q.name.to_ascii_lower().as_str() {
                "alias" => RData::Cname(Name::from_str("target.").unwrap()),
                "other" => RData::A(std::net::Ipv4Addr::new(198, 51, 100, 9)),
                _ => RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            };
            resp.answers.push(Record::new(q.name.clone(), 60, rdata));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

#[test]
/// A leftover entry would attach the next request to an orphan.
fn reactor_clears_singleflight_index_after_cname_chase() {
    let root = spawn_mock_authority_with_alias();
    let recursor = Recursor::new(vec![root], Duration::from_millis(800))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let alias = Name::from_str("alias.").unwrap();

    assert!(matches!(
        reactor.submit(
            &recursor,
            alias.clone(),
            RecordType::A,
            1,
            Instant::now(),
            false
        ),
        SubmitOutcome::Accepted
    ));
    let chased = drive_one(&mut reactor, &recursor).expect("별칭 추적 응답");
    assert!(
        chased
            .answers
            .iter()
            .any(|rec| matches!(rec.rdata, RData::A(ip) if ip.octets() == [192, 0, 2, 1])),
        "추적이 목표의 A까지 도달해야 한다: {:?}",
        chased.answers
    );
    assert_eq!(reactor.live(), 0, "세션은 모두 끝났다");
    assert!(
        reactor.inflight.is_empty(),
        "추적 후 원 이름의 단일비행 항목이 남았다: {:?}",
        reactor
            .inflight
            .keys()
            .map(|(name, qtype)| (String::from_utf8_lossy(name).into_owned(), *qtype))
            .collect::<Vec<_>>()
    );

    let other = Name::from_str("other.").unwrap();
    assert!(matches!(
        reactor.submit(&recursor, other, RecordType::A, 2, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    assert!(
        matches!(
            reactor.submit(&recursor, alias, RecordType::A, 3, Instant::now(), false),
            SubmitOutcome::Accepted
        ),
        "다른 이름의 진행 중 해석에 병합되면 안 된다"
    );
}

fn drive_one(reactor: &mut Reactor, recursor: &Recursor) -> Option<Message> {
    match reactor.run(recursor).pop() {
        Some(Completion::Answer(_, msg)) => Some(msg),
        _ => None,
    }
}

#[test]
fn reactor_never_relays_forged_authentic_data() {
    let root = spawn_mock_authority_forging_ad(true);
    let recursor = Recursor::new(vec![root], Duration::from_millis(800))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let qname = Name::from_str("example.").unwrap();

    let sync = recursor
        .resolve(&qname, RecordType::A)
        .expect("동기 해석 성공");
    assert!(!sync.header.authentic_data, "동기 경로: 미검증 AD는 0");

    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    assert!(matches!(
        reactor.submit(&recursor, qname, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    let msg = drive_one(&mut reactor, &recursor).expect("리액터 응답");
    assert!(!msg.header.authentic_data, "리액터: 미검증 AD는 0");
    assert_eq!(
        msg.header.authoritative, sync.header.authoritative,
        "리액터 AA는 동기 경로와 같아야 한다"
    );
    assert!(
        !sync.header.authoritative,
        "재귀 답은 이 서버의 권한이 아니므로 AA=0"
    );
}

#[test]
/// Same rule as the sync path's `a_slow_server_is_raced_by_the_next_one`; waiting out the first
/// server would add its whole delay.
fn reactor_races_a_slow_server_with_the_next_one() {
    /// Must be shorter than the per-server timeout.
    const SLOW_DELAY: Duration = Duration::from_millis(1500);
    let slow_ip = std::net::Ipv4Addr::new(192, 0, 2, 8);
    let fast_ip = std::net::Ipv4Addr::new(192, 0, 2, 9);
    let slow = spawn_mock_answering(false, slow_ip, SLOW_DELAY);
    let fast = spawn_mock_answering(false, fast_ip, Duration::ZERO);
    let recursor = Recursor::new(vec![slow, fast], Duration::from_secs(4))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let started = Instant::now();
    assert!(matches!(
        reactor.submit(
            &recursor,
            Name::from_str("example.").unwrap(),
            RecordType::A,
            1,
            started,
            false
        ),
        SubmitOutcome::Accepted
    ));

    let msg = drive_one(&mut reactor, &recursor).expect("리액터 응답");
    let elapsed = started.elapsed();
    assert!(
        matches!(msg.answers.first().map(|r| &r.rdata), Some(RData::A(ip)) if *ip == fast_ip),
        "{msg:?}"
    );
    assert!(
        elapsed >= crate::exchange::UNKNOWN_SERVER_PATIENCE && elapsed < SLOW_DELAY,
        "둘째 서버에 물은 시점이 기대와 다릅니다: {elapsed:?}"
    );
}

#[test]
/// Same rule as the sync path's `a_query_waits_on_at_most_two_exchanges_at_once`. The first two
/// servers stay silent, so the third is asked only after one of them times out.
fn reactor_waits_on_at_most_two_exchanges_at_once() {
    let silent = || {
        let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while sock.recv_from(&mut buf).is_ok() {}
        });
        addr
    };
    let first = silent();
    let second = silent();
    let third_sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let third = third_sock.local_addr().unwrap();
    let asked_third = std::sync::Arc::new(std::sync::Mutex::new(None::<Instant>));
    let record = asked_third.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while third_sock.recv_from(&mut buf).is_ok() {
            record.lock().unwrap().get_or_insert_with(Instant::now);
        }
    });

    let timeout = Duration::from_secs(4);
    let recursor = Recursor::new(vec![first, second, third], timeout)
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let started = Instant::now();
    assert!(matches!(
        reactor.submit(
            &recursor,
            Name::from_str("example.").unwrap(),
            RecordType::A,
            1,
            started,
            false
        ),
        SubmitOutcome::Accepted
    ));
    assert!(drive_one(&mut reactor, &recursor).is_none());

    let asked = asked_third
        .lock()
        .unwrap()
        .map(|at| at.duration_since(started))
        .expect("앞의 왕복이 끝나면 셋째 서버에도 물어야 합니다");
    assert!(
        asked >= timeout / 3,
        "앞의 두 왕복이 답을 기다리는 동안 셋째 서버에도 물었습니다: {asked:?}"
    );
}

#[test]
/// A server skipped because no socket was free for its address family says nothing about the
/// server, and the step it was skipped in then fails as `Busy`.
fn a_server_skipped_for_want_of_a_socket_is_not_held_against_it() {
    let recursor = Recursor::new(vec![spawn_mock_authority()], Duration::from_millis(800))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let now = Instant::now();
    let poller = Poller::new().unwrap();
    let place = Place {
        poller: &poller,
        slot: 0,
    };
    let mut session = Session::start(
        &recursor,
        Name::from_str("example.").unwrap(),
        RecordType::A,
        Start::Closest { validated: true },
        QueryBudget::new(&Budgets::default(), now + Duration::from_secs(1)),
        place,
        now,
    )
    .expect("세션을 시작하지 못했습니다");
    let skipped: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
    let unreachable: SocketAddr = "[2001:db8::2]:53".parse().unwrap();

    // Three failures in a row take a server out of rotation.
    for _ in 0..3 {
        session.not_sent(
            &recursor,
            skipped,
            &std::io::ErrorKind::QuotaExceeded.into(),
        );
        session.not_sent(
            &recursor,
            unreachable,
            &std::io::ErrorKind::NetworkUnreachable.into(),
        );
    }
    assert_eq!(
        recursor.order_by_infra(&[skipped, unreachable], &Name::root()),
        vec![skipped],
        "소켓이 없어 건너뛴 서버를 실패로 셌거나, 닿지 않는 서버를 세지 않았습니다"
    );
    assert!(
        matches!(
            session.exhausted(crate::RecurseError::NoResponse, now),
            SessionEnd::Failed(crate::RecurseError::Busy)
        ),
        "건너뛴 서버가 있는 단계를 다른 실패로 끝냈습니다"
    );
}
