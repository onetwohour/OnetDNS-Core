use super::*;
use crate::secondary::XferRole;

/// Uses the real serial prober.
fn probe_soa_serial(
    address: std::net::SocketAddr,
    origin: &str,
    key: Option<onetdns_dnssec::tsig::TsigKey>,
) -> Result<u32, String> {
    let entry = XferEntry {
        origin: origin.to_string(),
        file: None,
        primary: address.ip(),
        port: address.port(),
        tsig_key: key.as_ref().map(|key| key.name.to_ascii_lower()),
        role: XferRole::Zone,
    };
    let keys: Vec<_> = key.into_iter().collect();
    let mut prober = SecondarySoaProber::new(std::slice::from_ref(&entry)).unwrap();
    prober
        .start(
            SecondaryRefreshJob {
                entry,
                current_serial: None,
                had_zone: false,
                last_ok: unix_now(),
                refresh: 300,
                retry: 60,
                expire: 86_400,
                priority: true,
                force_axfr: false,
            },
            &keys,
            Duration::from_secs(1),
        )
        .map_err(|error| error.1.clone())?;
    let limit = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(result) = prober.poll(&keys).pop() {
            return result.result;
        }
        assert!(
            std::time::Instant::now() < limit,
            "시리얼 확인이 끝나지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn secondary_soa_probe_requires_authority_and_verifies_tsig() {
    use onetdns_dnssec::tsig;
    use onetdns_proto::{DnsClass, Message, RData, Record, RecordType, Soa};

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let key = tsig::TsigKey::new(
        onetdns_proto::Name::from_str("secondary-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let server_key = key.clone();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        let (stripped, request_mac) =
            tsig::verify_wire(&wire[..length], &server_key, unix_now(), None).unwrap();
        let request = Message::parse(&stripped).unwrap();
        let origin = request.questions[0].name.clone();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.questions = request.questions;
        response.answers.push(Record {
            name: origin.clone(),
            rtype: RecordType::SOA,
            class: DnsClass::IN,
            ttl: 300,
            rdata: RData::soa(Soa {
                mname: onetdns_proto::Name::from_str("ns.probe.test").unwrap(),
                rname: onetdns_proto::Name::from_str("admin.probe.test").unwrap(),
                serial: 42,
                refresh: 300,
                retry: 60,
                expire: 86400,
                minimum: 60,
            }),
        });
        tsig::sign_message(&mut response, &server_key, unix_now(), Some(&request_mac)).unwrap();
        socket
            .send_to(&response.try_encode().unwrap(), peer)
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    assert_eq!(
        probe_soa_serial(address, "probe.test", Some(key.clone())).unwrap(),
        42
    );
    server.join().unwrap();

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        let request = Message::parse(&wire[..length]).unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.questions = request.questions;
        socket
            .send_to(&response.try_encode().unwrap(), peer)
            .unwrap();
    });
    assert!(probe_soa_serial(address, "probe.test", None).is_err());
    server.join().unwrap();
}

#[test]
/// Otherwise a serial injected by someone else would be trusted.
fn multiplexed_soa_probe_ignores_same_id_wrong_question() {
    use onetdns_proto::{DnsClass, Message, RData, Record, RecordType, Soa};

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        let request = Message::parse(&wire[..length]).unwrap();
        let answer = |origin: onetdns_proto::Name| {
            Record::new(
                origin,
                300,
                RData::soa(Soa {
                    mname: onetdns_proto::Name::from_str("ns.secondary.test").unwrap(),
                    rname: onetdns_proto::Name::from_str("admin.secondary.test").unwrap(),
                    serial: 42,
                    refresh: 300,
                    retry: 60,
                    expire: 86_400,
                    minimum: 60,
                }),
            )
        };
        let mut wrong = Message::default();
        wrong.header.id = request.header.id;
        wrong.header.response = true;
        wrong.header.authoritative = true;
        let wrong_name = onetdns_proto::Name::from_str("wrong.secondary.test").unwrap();
        wrong.questions.push(onetdns_proto::Question {
            name: wrong_name.clone(),
            qtype: RecordType::SOA,
            qclass: DnsClass::IN,
        });
        wrong.answers.push(answer(wrong_name));
        socket.send_to(&wrong.try_encode().unwrap(), peer).unwrap();

        let origin = request.questions[0].name.clone();
        let mut correct = Message::default();
        correct.header.id = request.header.id;
        correct.header.response = true;
        correct.header.authoritative = true;
        correct.questions = request.questions;
        correct.answers.push(answer(origin));
        socket
            .send_to(&correct.try_encode().unwrap(), peer)
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    let entry = XferEntry {
        origin: "probe.secondary.test".to_string(),
        file: None,
        primary: address.ip(),
        port: address.port(),
        tsig_key: None,
        role: XferRole::Zone,
    };
    let mut prober = SecondarySoaProber::new(std::slice::from_ref(&entry)).unwrap();
    let started = prober.start(
        SecondaryRefreshJob {
            entry,
            current_serial: None,
            had_zone: false,
            last_ok: unix_now(),
            refresh: 300,
            retry: 60,
            expire: 86_400,
            priority: true,
            force_axfr: false,
        },
        &[],
        Duration::from_secs(1),
    );
    assert!(started.is_ok());
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    let serial = loop {
        if let Some(result) = prober.poll(&[]).pop() {
            break result.result.unwrap();
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(serial, 42);
    assert_eq!(prober.len(), 0);
    server.join().unwrap();
}
