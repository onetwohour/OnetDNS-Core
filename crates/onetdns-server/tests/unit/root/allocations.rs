use super::*;

use onetdns_core::test_alloc;
use onetdns_core::test_sockets::udp_server;
use onetdns_core::test_time::WAIT;
use onetdns_forward::{ForwardError, Upstream};
use onetdns_proto::{Writer, EDNS_CLIENT_SUBNET, EDNS_COOKIE, EDNS_NSID};
use onetdns_resolver::backend::Base;
use onetdns_runtime::{LaneDisposition, Now, Tag, SERVER_UDP_MAX};

use crate::testing::allocations::{fewest, fresh, udp_ctx, Sent, RUN};

const FORWARDED_MISS: usize = 4;

#[test]
fn a_signed_answer_of_a_zone_allocates_nothing() {
    use super::zones::wire::{asking, serving, zone};

    let signed = zone("nsec.test", Some(onetdns_dnssec::sign::DenialMode::Nsec));
    let server = serving(&[signed], vec![], false);
    for name in ["alias.nsec.test", "nx.nsec.test"] {
        let request = asking(name, RecordType::A, Some((1232, true)));
        let packet = request.try_encode().unwrap();
        assert_eq!(fewest(&server, &vec![packet; RUN]), 0, "{name}");
    }
}

#[test]
fn a_stored_answer_with_every_option_allocates_nothing() {
    let server = server_over("||blocked.example^", fixed_answer_cache());
    update_features(&server, |features| {
        let keeper = onetdns_security::CookieKeeper::from_master_secret(&[7; 16]);
        features.cookies.keeper = Some(Arc::new(keeper));
        features.nsid = Some(b"ns1".to_vec());
        features.ecs_in_use = true;
    });
    for name in ["ok.example", "blocked.example"] {
        let mut request = q(name);
        let options = &mut request.edns.get_or_insert_default().options;
        options.push(EDNS_COOKIE, &[1; 8]);
        options.push(EDNS_NSID, &[]);
        options.push(EDNS_CLIENT_SUBNET, &[0, 1, 0, 0]);
        let packet = request.try_encode().unwrap();
        assert_eq!(fewest(&server, &vec![packet; RUN]), 0, "{name}");
    }
}

#[test]
fn a_miss_allocates_as_often_as_pinned() {
    let lane = |parity| {
        let (server, _stats) = parity_server_recording(spawn_parity_authority(), parity, WAIT);
        fewest(&server, &fresh("l"))
    };
    assert_eq!(
        [
            ("recursion", lane(Parity::Recurse)),
            ("forwarding", lane(Parity::Forward)),
        ],
        [("recursion", 10), ("forwarding", FORWARDED_MISS as u64)],
        "늘었으면 새 할당을 없애고, 줄었으면 고정값을 낮춥니다"
    );
}

#[test]
fn a_busy_lane_reuses_what_held_its_queries() {
    const WAITING: usize = 64;
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    upstream.set_read_timeout(Some(WAIT)).unwrap();
    let address = upstream.local_addr().unwrap();
    let (server, _stats) = parity_server_recording(address, Parity::Forward, WAIT);
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = server.lane(&poller);
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut ready = Vec::new();
    let mut round = |round: usize| {
        let mut sent = Sent(0);
        let packets: Vec<_> = (0..WAITING)
            .map(|i| onetdns_core::test_sockets::query(7, &format!("r{round}n{i:02}")))
            .collect();
        let before = test_alloc::allocations();
        for packet in &packets {
            let (ctx, now) = (udp_ctx(packet), Now::read());
            writer.clear();
            lane.submit(packet, &ctx, Tag::default(), now.instant, now, &mut writer);
        }
        let mut allocations = test_alloc::allocations() - before;
        for _ in 0..WAITING {
            let mut packet = [0; 512];
            let (len, from) = upstream.recv_from(&mut packet).expect("레인이 보낸 질의");
            let request = Message::parse(&packet[..len]).unwrap();
            let rdata = RData::A(Ipv4Addr::new(192, 0, 2, 1));
            let answer = onetdns_core::test_sockets::answer_for(&request, rdata);
            let answer = answer.try_encode().unwrap();
            upstream.send_to(&answer, from).unwrap();
        }
        let deadline = Instant::now() + WAIT;
        while sent.0 < WAITING && Instant::now() < deadline {
            poller
                .wait(&mut ready, Some(Duration::from_secs(1)))
                .unwrap();
            let before = test_alloc::allocations();
            lane.advance(&ready, Now::read(), &mut writer, &mut sent);
            allocations += test_alloc::allocations() - before;
        }
        assert_eq!(sent.0, WAITING);
        allocations
    };
    let fewest = (0..8).map(&mut round).min().unwrap();
    assert!(
        fewest <= (WAITING * FORWARDED_MISS + WAITING / 2) as u64,
        "질의 {WAITING}개를 함께 처리할 때 {fewest}번 할당합니다"
    );
}

fn sealing_to_the_silent() -> Arc<Forwarder> {
    let provider = onetdns_dnscrypt::Provider::generate("2.dnscrypt-cert.test", 86_400);
    let key = provider.provider_public_key();
    let certified = udp_server(([127, 0, 0, 1], 0), move |request| {
        let answer = provider.cert_txt_response(&request.try_encode().ok()?)?;
        Message::parse(&answer).ok()
    });
    let upstream = Upstream::dnscrypt(certified, "2.dnscrypt-cert.test", key, None);
    let forwarder = Forwarder::with_upstreams(vec![upstream], Duration::from_millis(800));
    let forwarder = Arc::new(forwarder);
    assert_eq!(
        forwarder.resolve(&q("first")).err(),
        Some(ForwardError::Timeout)
    );
    forwarder
}

#[test]
fn a_query_that_waits_takes_no_more_than_its_room() {
    use onetdns_core::quota::EXCHANGE_BYTES;

    // What Linux keeps for the socket.
    const KERNEL: usize = 3 << 10;
    // As many as fill the room before it doubles.
    const WAITING: usize = 512;
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let name = ["a".repeat(63), "b".repeat(63), "c".repeat(63)].join(".");
    let upstream = silent.local_addr().unwrap();
    let sealed = server_over("", Base::Forward(sealing_to_the_silent()));
    for (what, server) in [
        (
            "recurse",
            parity_server_with(upstream, Parity::Recurse, WAIT),
        ),
        (
            "forward",
            parity_server_with(upstream, Parity::Forward, WAIT),
        ),
        ("dnscrypt", sealed),
    ] {
        let (recorder, _stats) = querylog_recorder();
        let server = server.with_recorder(Some(recorder));
        let poller = onetdns_core::poll::Poller::new().unwrap();
        let mut lane = server.lane(&poller);
        let mut writer = Writer::with_limit(SERVER_UDP_MAX);
        let kept = test_alloc::kept(|| {
            for i in 0..WAITING {
                let packet = onetdns_core::test_sockets::query(7, &format!("q{i:04}.{name}"));
                let (ctx, now) = (udp_ctx(&packet), Now::read());
                let tag = Tag::default();
                let submitted = lane.submit(&packet, &ctx, tag, now.instant, now, &mut writer);
                assert_eq!(submitted, LaneDisposition::Submitted);
            }
        });
        let each = kept / WAITING;
        assert!(
            each <= EXCHANGE_BYTES - KERNEL,
            "질의 하나가 {each}바이트를 쥡니다: {what}"
        );
    }
}
