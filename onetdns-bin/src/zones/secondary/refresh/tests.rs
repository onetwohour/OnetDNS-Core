use super::*;
use crate::testing::tcp_udp_test_listeners;
use crate::zones::secondary::admission::{XfrBufferBudget, SECONDARY_XFR_FRAME_OVERHEAD_BYTES};
use crate::zones::secondary::ixfr::build_ixfr_query;
use crate::zones::secondary::testing::{axfr_test_server, zone_entry};
use crate::zones::secondary::xfr::encode_xfr_request;

/// Sends a valid transfer at a limited throughput.
fn xfr_throttled_record_server(
    records: Vec<onetdns_proto::Record>,
    chunk_bytes: usize,
    pause: Duration,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut request_wire = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut request_wire).unwrap();
        let request = onetdns_proto::Message::parse(&request_wire).unwrap();
        let mut response = onetdns_proto::Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.questions = request.questions;
        response.answers = records;
        let wire = response.try_encode().unwrap();
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .unwrap();
        for chunk in wire.chunks(chunk_bytes) {
            if stream.write_all(chunk).is_err() {
                break;
            }
            std::thread::sleep(pause);
        }
    });
    (address, server)
}

#[test]
/// Early in a transfer no bytes are credited, so the budget is nearly just the base time, which
/// is set long enough for a late first byte on a loaded machine. The server sends at several
/// times the throughput floor, so the budget stays ahead of elapsed time even when sleeps
/// stretch. The record count makes the transfer outlast the base time while keeping each
/// message under 65535 bytes.
///
/// With smaller numbers the test would finish within the base time and prove nothing; the
/// elapsed-time assertion below catches that.
fn axfr_progress_extends_the_total_deadline() {
    use onetdns_proto::{Name, RData, Record, Soa};

    let origin = Name::from_str("progress-xfr.test").unwrap();
    let soa = Record::new(
        origin.clone(),
        60,
        RData::soa(Soa {
            mname: Name::from_str("ns.progress-xfr.test").unwrap(),
            rname: Name::from_str("hostmaster.progress-xfr.test").unwrap(),
            serial: 1,
            refresh: 300,
            retry: 60,
            expire: 86_400,
            minimum: 60,
        }),
    );
    let mut records = Vec::with_capacity(2_804);
    records.push(soa.clone());
    records.push(Record::new(
        origin.clone(),
        60,
        RData::Ns(Name::from_str("ns.progress-xfr.test").unwrap()),
    ));
    records.push(Record::new(
        Name::from_str("ns.progress-xfr.test").unwrap(),
        60,
        RData::A("192.0.2.53".parse().unwrap()),
    ));
    for index in 0..2_800 {
        records.push(Record::new(
            Name::from_str(&format!("r{index}.progress-xfr.test")).unwrap(),
            60,
            RData::A("192.0.2.1".parse().unwrap()),
        ));
    }
    records.push(soa);

    let (address, server) = xfr_throttled_record_server(records, 4_096, Duration::from_millis(40));
    let job = SecondaryRefreshJob::new(
        Arc::new(zone_entry(&origin.to_ascii_lower(), address)),
        true,
    );
    let mut admission = SecondaryXfrAdmission::default();
    admission
        .start(job, 1, None, &[], Duration::from_millis(400))
        .map_err(|error| error.1.clone())
        .unwrap();
    let started = std::time::Instant::now();
    let prepared = loop {
        let (mut ready, failed) = admission.poll();
        if let Some((_, error)) = failed.into_iter().next() {
            panic!("진전 중인 XFR가 실패했습니다: {error}");
        }
        if let Some(ready) = ready.pop() {
            break ready;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "진전 중인 XFR가 끝나지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(2));
    };
    server.join().unwrap();
    assert!(
        started.elapsed() > Duration::from_millis(400),
        "전송이 기본 시간 안에 끝나 진전 연장을 증명하지 못했습니다"
    );
    let PreparedSecondaryXfr {
        job,
        remote_serial,
        current,
        io,
        reservation,
    } = prepared;
    let outcome = run_prepared_secondary_transfer(
        &job.entry,
        current.as_ref(),
        remote_serial,
        &[],
        io,
        reservation,
    )
    .expect("실제 바이트가 충분히 들어오면 전체 데드라인이 진전에 비례해야 합니다");
    assert!(matches!(
        outcome,
        SecondaryXferOutcome::Zone(zone, SecondaryXferKind::Axfr)
            if zone.soa().serial == 1 && zone.axfr_records().len() == 2_804
    ));
}

fn xfr_rcode_server(rcode: u16) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut request_wire = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut request_wire).unwrap();
        let request = onetdns_proto::Message::parse(&request_wire).unwrap();
        let mut response = onetdns_proto::Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.header.rcode = rcode;
        response.questions = request.questions;
        let wire = response.try_encode().unwrap();
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&wire).unwrap();
    });
    (address, server)
}

fn prepared_xfr_io(
    address: std::net::SocketAddr,
    query: onetdns_proto::Message,
) -> (PreparedXfrIo, XfrBufferReservation) {
    use std::io::{Read, Write};
    let encoded = encode_xfr_request(query, None).unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream.write_all(&encoded.framed_wire).unwrap();
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).unwrap();
    let mut first_message = vec![0u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut first_message).unwrap();
    let budget = Arc::new(XfrBufferBudget::new(usize::MAX));
    let mut reservation = budget.reservation();
    assert!(reservation.try_grow(first_message.len() + SECONDARY_XFR_FRAME_OVERHEAD_BYTES));
    (
        PreparedXfrIo {
            query: encoded.query,
            request_mac: encoded.request_mac,
            messages: vec![first_message.into_boxed_slice()],
        },
        reservation,
    )
}

#[test]
fn ixfr_notimp_asks_the_coordinator_for_a_full_transfer() {
    let current = onetdns_authority::parse_zone(
        "$ORIGIN ix-notimp.test.\n@ IN SOA ns admin 30 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        "ix-notimp.test",
    )
    .unwrap();
    let (address, server) = xfr_rcode_server(onetdns_proto::ResponseCode::NotImp.0);
    let entry = zone_entry("ix-notimp.test", address);
    let (prepared, reservation) = prepared_xfr_io(address, build_ixfr_query(&current).unwrap());
    let outcome =
        run_prepared_secondary_transfer(&entry, Some(&current), 31, &[], prepared, reservation)
            .unwrap();
    server.join().unwrap();
    assert!(matches!(
        outcome,
        SecondaryXferOutcome::NeedsFullTransfer { remote_serial: 31 }
    ));
}

fn secondary_soa_test_server(
    delay: Duration,
    observed: Option<std::sync::mpsc::Sender<std::time::Instant>>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use onetdns_proto::{DnsClass, Message, RData, Record, RecordType, Soa};

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = socket.recv_from(&mut wire).unwrap();
        if let Some(observed) = observed {
            observed.send(std::time::Instant::now()).unwrap();
        }
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        let request = Message::parse(&wire[..length]).unwrap();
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
                mname: onetdns_proto::Name::from_str("ns.secondary.test").unwrap(),
                rname: onetdns_proto::Name::from_str("admin.secondary.test").unwrap(),
                serial: 1,
                refresh: 300,
                retry: 60,
                expire: 86_400,
                minimum: 60,
            }),
        });
        socket
            .send_to(&response.try_encode().unwrap(), peer)
            .unwrap();
    });
    (address, server)
}

#[test]
fn eight_stalled_secondaries_do_not_block_another_zone_refresh() {
    let (observed_tx, observed_rx) = std::sync::mpsc::channel();
    let (fast_addr, fast_server) = secondary_soa_test_server(Duration::ZERO, Some(observed_tx));
    let zone = |origin: &str| {
        onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
            ),
            origin,
        )
        .unwrap()
    };
    let mut zones = onetdns_authority::ZoneStore::new();
    let secondary = |origin: &str, address: std::net::SocketAddr| onetdns_config::SecondaryZone {
        origin: origin.to_string(),
        file: None,
        primary: Some(address.ip()),
        primary_port: Some(address.port()),
        tsig_key: None,
    };
    let mut config = Config::default();
    let mut slow_servers = Vec::new();
    for index in 0..8 {
        let origin = format!("slow-{index}.secondary.test");
        let (address, server) = secondary_soa_test_server(Duration::from_millis(1_500), None);
        zones.add(zone(&origin));
        config.secondary.push(secondary(&origin, address));
        slow_servers.push(server);
    }
    zones.add(zone("fast-secondary.test"));
    config
        .secondary
        .push(secondary("fast-secondary.test", fast_addr));
    let store = Arc::new(onetdns_core::SnapshotCell::from_pointee(zones));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kick = Arc::new(native::NotifyKick::default());
    let started = std::time::Instant::now();
    let coordinator = spawn_secondary_refresh_with_timeout(
        &config,
        Vec::new(),
        store,
        Arc::default(),
        kick.clone(),
        NotifySender::disabled(),
        shutdown.clone(),
        Duration::from_secs(2),
    )
    .unwrap();

    let observed = observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(
        observed.duration_since(started) < Duration::from_millis(750),
        "8개 느린 primary의 1.5초 대기가 정상 영역의 SOA 확인을 막았습니다"
    );
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    kick.push(&zone_name("fast-secondary.test"));
    coordinator.join().unwrap();
    for server in slow_servers {
        server.join().unwrap();
    }
    fast_server.join().unwrap();

    assert_eq!(secondary_refresh_parallelism(0), 1);
    assert_eq!(secondary_refresh_parallelism(2), 2);
    assert_eq!(secondary_refresh_parallelism(usize::MAX), 4);
}

fn ixfr_notimp_primary(
    origin: String,
    seen: std::sync::mpsc::Sender<onetdns_proto::RecordType>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use onetdns_proto::{Message, RecordType};
    use std::io::{Read, Write};

    let (listener, udp, address) = tcp_udp_test_listeners();
    let zone = onetdns_authority::parse_zone(
        &format!(
            "$ORIGIN {origin}.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.2\n"
        ),
        &origin,
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = udp.recv_from(&mut wire).unwrap();
        let soa_request = Message::parse(&wire[..length]).unwrap();
        let mut soa_response = Message::default();
        soa_response.header.id = soa_request.header.id;
        soa_response.header.response = true;
        soa_response.header.authoritative = true;
        soa_response.questions = soa_request.questions;
        soa_response.answers.push(zone.soa_record());
        udp.send_to(&soa_response.try_encode().unwrap(), peer)
            .unwrap();

        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).unwrap();
            let mut query_wire = vec![0; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut query_wire).unwrap();
            let query = Message::parse(&query_wire).unwrap();
            let qtype = query.questions[0].qtype;
            seen.send(qtype).unwrap();

            let mut response = Message::default();
            response.header.id = query.header.id;
            response.header.response = true;
            response.header.authoritative = true;
            response.questions = query.questions;
            if qtype == RecordType(251) {
                response.header.rcode = onetdns_proto::ResponseCode::NotImp.0;
            } else {
                response.answers = zone.axfr_records();
            }
            let response_wire = response.try_encode().unwrap();
            stream
                .write_all(&(response_wire.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&response_wire).unwrap();
            if qtype != RecordType(251) {
                return;
            }
        }
    });
    (address, server)
}

fn stalls_after_first_frame_primary(
    origin: String,
    sent: std::sync::mpsc::Sender<()>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use onetdns_proto::Message;
    use std::io::{Read, Write};

    let (listener, udp, address) = tcp_udp_test_listeners();
    let zone = onetdns_authority::parse_zone(
        &format!(
            "$ORIGIN {origin}.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.2\n"
        ),
        &origin,
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = udp.recv_from(&mut wire).unwrap();
        let soa_request = Message::parse(&wire[..length]).unwrap();
        let mut soa_response = Message::default();
        soa_response.header.id = soa_request.header.id;
        soa_response.header.response = true;
        soa_response.header.authoritative = true;
        soa_response.questions = soa_request.questions;
        soa_response.answers.push(zone.soa_record());
        udp.send_to(&soa_response.try_encode().unwrap(), peer)
            .unwrap();

        let (mut stream, _) = listener.accept().unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut query_wire = vec![0; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut query_wire).unwrap();
        let query = Message::parse(&query_wire).unwrap();

        let mut response = Message::default();
        response.header.id = query.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.questions = query.questions;
        response.answers = vec![zone.soa_record()];
        let response_wire = response.try_encode().unwrap();
        stream
            .write_all(&(response_wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&response_wire).unwrap();
        sent.send(()).unwrap();

        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte);
    });
    (address, server)
}

/// SOA and two transfer frames, all under a valid TSIG chain.
fn signed_secondary_xfr_primary(
    origin: String,
    key: onetdns_dnssec::tsig::TsigKey,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use onetdns_dnssec::tsig;
    use onetdns_proto::Message;
    use std::io::{Read, Write};

    let (listener, udp, address) = tcp_udp_test_listeners();
    let zone = onetdns_authority::parse_zone(
        &format!(
            "$ORIGIN {origin}.\n@ 120 IN SOA ns admin 2 300 60 86400 60\n@ 120 IN NS ns\nns 120 IN A 192.0.2.2\n"
        ),
        &origin,
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = udp.recv_from(&mut wire).unwrap();
        let (soa_wire, soa_request_mac) =
            tsig::verify_wire(&wire[..length], &key, unix_now(), None).unwrap();
        let soa_request = Message::parse(&soa_wire).unwrap();
        let mut soa_response = Message::default();
        soa_response.header.id = soa_request.header.id;
        soa_response.header.response = true;
        soa_response.header.authoritative = true;
        soa_response.questions = soa_request.questions;
        soa_response.answers.push(zone.soa_record());
        tsig::sign_message(&mut soa_response, &key, unix_now(), Some(&soa_request_mac)).unwrap();
        udp.send_to(&soa_response.try_encode().unwrap(), peer)
            .unwrap();

        let (mut stream, _) = listener.accept().unwrap();
        let mut request_length = [0u8; 2];
        stream.read_exact(&mut request_length).unwrap();
        let mut request_wire = vec![0; u16::from_be_bytes(request_length) as usize];
        stream.read_exact(&mut request_wire).unwrap();
        let (query_wire, request_mac) =
            tsig::verify_wire(&request_wire, &key, unix_now(), None).unwrap();
        let query = Message::parse(&query_wire).unwrap();
        let records = zone.axfr_records();

        let mut first = Message::default();
        first.header.id = query.header.id;
        first.header.response = true;
        first.header.authoritative = true;
        first.questions = query.questions;
        first
            .answers
            .extend_from_slice(&records[..records.len() - 1]);
        let first_mac =
            tsig::sign_message(&mut first, &key, unix_now(), Some(&request_mac)).unwrap();
        let first_wire = first.try_encode().unwrap();
        stream
            .write_all(&(first_wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&first_wire).unwrap();

        let mut last = Message::default();
        last.header.id = query.header.id;
        last.header.response = true;
        last.header.authoritative = true;
        last.answers.push(records.last().unwrap().clone());
        tsig::sign_subsequent(&mut last, &key, unix_now(), &first_mac).unwrap();
        let last_wire = last.try_encode().unwrap();
        stream
            .write_all(&(last_wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&last_wire).unwrap();
    });
    (address, server)
}

#[test]
/// The TSIG chain starts from the request MAC.
fn secondary_nonblocking_xfr_preserves_multi_frame_tsig_chain() {
    let origin = "signed-secondary.test";
    let key = onetdns_dnssec::tsig::TsigKey::new(
        onetdns_proto::Name::from_str("secondary-xfr-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let (address, server) = signed_secondary_xfr_primary(origin.to_string(), key.clone());

    let mut zones = onetdns_authority::ZoneStore::new();
    zones.add(
        onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN {origin}.\n@ 120 IN SOA ns admin 1 300 60 86400 60\n@ 120 IN NS ns\nns 120 IN A 192.0.2.1\n"
            ),
            origin,
        )
        .unwrap(),
    );
    let mut config = Config::default();
    config.secondary.push(onetdns_config::SecondaryZone {
        origin: origin.to_string(),
        file: None,
        primary: Some(address.ip()),
        primary_port: Some(address.port()),
        tsig_key: Some("secondary-xfr-key".to_string()),
    });

    let store = Arc::new(onetdns_core::SnapshotCell::from_pointee(zones));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kick = Arc::new(native::NotifyKick::default());
    let coordinator = spawn_secondary_refresh_with_timeout(
        &config,
        vec![key],
        store.clone(),
        Arc::default(),
        kick.clone(),
        NotifySender::disabled(),
        shutdown.clone(),
        Duration::from_secs(2),
    )
    .unwrap();

    let name = onetdns_proto::Name::from_str(origin).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if store
            .load()
            .zone_exact(&name)
            .is_some_and(|zone| zone.soa().serial == 2)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "TSIG 다중 frame XFR가 검증·적용되지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        store
            .load()
            .zone_exact(&name)
            .unwrap()
            .axfr_records_iter()
            .next()
            .unwrap()
            .ttl,
        120
    );

    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    kick.push(&name);
    coordinator.join().unwrap();
    server.join().unwrap();
}

#[test]
fn primaries_that_stall_after_the_first_frame_release_their_parser_slot() {
    let mut config = Config::default();
    let mut zones = onetdns_authority::ZoneStore::new();
    let mut servers = Vec::new();
    let stalled = SECONDARY_REFRESH_MAX_IN_FLIGHT * 2;
    let (stalled_tx, stalled_rx) = std::sync::mpsc::channel();
    for index in 0..stalled {
        let origin = format!("frame-stall-{index}.secondary.test");
        let (address, server) =
            stalls_after_first_frame_primary(origin.clone(), stalled_tx.clone());
        zones.add(
            onetdns_authority::parse_zone(
                &format!(
                    "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
                ),
                &origin,
            )
            .unwrap(),
        );
        config.secondary.push(onetdns_config::SecondaryZone {
            origin: origin.clone(),
            file: None,
            primary: Some(address.ip()),
            primary_port: Some(address.port()),
            tsig_key: None,
        });
        servers.push(server);
    }
    drop(stalled_tx);

    let fast_origin = "frame-fast.secondary.test";
    let (gate_tx, gate_rx) = std::sync::mpsc::channel();
    let (observed_tx, _observed_rx) = std::sync::mpsc::channel();
    let (fast_address, fast_server) = secondary_xfr_admission_test_server(
        fast_origin.to_string(),
        false,
        observed_tx,
        Some(gate_rx),
    );
    zones.add(
        onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN {fast_origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
            ),
            fast_origin,
        )
        .unwrap(),
    );
    config.secondary.push(onetdns_config::SecondaryZone {
        origin: fast_origin.to_string(),
        file: None,
        primary: Some(fast_address.ip()),
        primary_port: Some(fast_address.port()),
        tsig_key: None,
    });

    let store = Arc::new(onetdns_core::SnapshotCell::from_pointee(zones));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kick = Arc::new(native::NotifyKick::default());
    let started = std::time::Instant::now();
    let coordinator = spawn_secondary_refresh_with_timeout(
        &config,
        Vec::new(),
        store.clone(),
        Arc::default(),
        kick.clone(),
        NotifySender::disabled(),
        shutdown.clone(),
        Duration::from_secs(10),
    )
    .unwrap();

    for _ in 0..stalled {
        stalled_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(100));
    gate_tx.send(()).unwrap();

    let fast_name = onetdns_proto::Name::from_str(fast_origin).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_millis(750);
    loop {
        if store
            .load()
            .zone_exact(&fast_name)
            .is_some_and(|zone| zone.soa().serial == 2)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "첫 frame 뒤 멈춘 8개 원본이 정상 영역의 parser 진입을 막았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "정상 영역은 stalled 원본의 2초 idle timeout 전에 수렴해야 합니다"
    );

    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    kick.push(&fast_name);
    coordinator.join().unwrap();
    for server in servers {
        server.join().unwrap();
    }
    fast_server.join().unwrap();
}

#[test]
fn secondary_recovers_from_an_ixfr_only_notimp_primary() {
    let origin = "notimp.secondary.test";
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (address, server) = ixfr_notimp_primary(origin.to_string(), seen_tx);

    let mut zones = onetdns_authority::ZoneStore::new();
    zones.add(
        onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
            ),
            origin,
        )
        .unwrap(),
    );
    let mut config = Config::default();
    config.secondary.push(onetdns_config::SecondaryZone {
        origin: origin.to_string(),
        file: None,
        primary: Some(address.ip()),
        primary_port: Some(address.port()),
        tsig_key: None,
    });

    let store = Arc::new(onetdns_core::SnapshotCell::from_pointee(zones));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let coordinator = spawn_secondary_refresh_with_timeout(
        &config,
        Vec::new(),
        store.clone(),
        Arc::default(),
        Arc::new(native::NotifyKick::default()),
        NotifySender::disabled(),
        shutdown.clone(),
        Duration::from_millis(1_500),
    )
    .unwrap();

    assert_eq!(
        seen_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        onetdns_proto::RecordType(251),
        "기준 영역이 있으면 먼저 IXFR로 묻는다"
    );
    assert_eq!(
        seen_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        onetdns_proto::RecordType(252),
        "NOTIMP 뒤에는 AXFR로 다시 물어야 한다"
    );

    let name = onetdns_proto::Name::from_str(origin).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if store
            .load()
            .zone_exact(&name)
            .is_some_and(|zone| zone.soa().serial == 2)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "IXFR를 지원하지 않는 primary에서 영역을 받지 못했습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = coordinator.join();
    let _ = server.join();
}

#[test]
fn eight_tcp_stalled_secondaries_do_not_consume_xfr_workers() {
    let zone = |origin: &str| {
        onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
            ),
            origin,
        )
        .unwrap()
    };
    let secondary = |origin: &str, address: std::net::SocketAddr| onetdns_config::SecondaryZone {
        origin: origin.to_string(),
        file: None,
        primary: Some(address.ip()),
        primary_port: Some(address.port()),
        tsig_key: None,
    };
    let (observed_tx, observed_rx) = std::sync::mpsc::channel();
    let mut zones = onetdns_authority::ZoneStore::new();
    let mut config = Config::default();
    let mut servers = Vec::new();
    for index in 0..8 {
        let origin = format!("tcp-stall-{index}.secondary.test");
        let (address, server) =
            secondary_xfr_admission_test_server(origin.clone(), true, observed_tx.clone(), None);
        zones.add(zone(&origin));
        config.secondary.push(secondary(&origin, address));
        servers.push(server);
    }
    let fast_origin = "tcp-fast.secondary.test";
    let (fast_address, fast_server) =
        secondary_xfr_admission_test_server(fast_origin.to_string(), false, observed_tx, None);
    zones.add(zone(fast_origin));
    config.secondary.push(secondary(fast_origin, fast_address));

    let store = Arc::new(onetdns_core::SnapshotCell::from_pointee(zones));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kick = Arc::new(native::NotifyKick::default());
    let started = std::time::Instant::now();
    let coordinator = spawn_secondary_refresh_with_timeout(
        &config,
        Vec::new(),
        store.clone(),
        Arc::default(),
        kick.clone(),
        NotifySender::disabled(),
        shutdown.clone(),
        Duration::from_millis(1_500),
    )
    .unwrap();

    let mut observed = Vec::new();
    for _ in 0..9 {
        observed.push(observed_rx.recv_timeout(Duration::from_secs(1)).unwrap());
    }
    assert!(
        observed
            .iter()
            .all(|(_, at)| at.duration_since(started) < Duration::from_millis(750)),
        "8개 TCP 무응답 원본 뒤의 정상 원본까지 즉시 admission되어야 합니다"
    );
    let fast_name = onetdns_proto::Name::from_str(fast_origin).unwrap();
    let deadline = started + Duration::from_millis(750);
    loop {
        if store
            .load()
            .zone_exact(&fast_name)
            .is_some_and(|zone| zone.soa().serial == 2)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "TCP에서 멈춘 8개 원본이 정상 영역 전송을 막았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    kick.push(&fast_name);
    coordinator.join().unwrap();
    for server in servers {
        server.join().unwrap();
    }
    fast_server.join().unwrap();
}

fn secondary_xfr_admission_test_server(
    origin: String,
    stall_after_query: bool,
    observed: std::sync::mpsc::Sender<(String, std::time::Instant)>,
    soa_gate: Option<std::sync::mpsc::Receiver<()>>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use onetdns_proto::Message;
    use std::io::{Read, Write};

    let (listener, udp, address) = tcp_udp_test_listeners();
    let zone = onetdns_authority::parse_zone(
        &format!(
            "$ORIGIN {origin}.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.2\n"
        ),
        &origin,
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = udp.recv_from(&mut wire).unwrap();
        let soa_request = Message::parse(&wire[..length]).unwrap();
        let mut soa_response = Message::default();
        soa_response.header.id = soa_request.header.id;
        soa_response.header.response = true;
        soa_response.header.authoritative = true;
        soa_response.questions = soa_request.questions;
        soa_response.answers.push(zone.soa_record());
        if let Some(gate) = soa_gate {
            gate.recv_timeout(Duration::from_secs(3)).unwrap();
        }
        udp.send_to(&soa_response.try_encode().unwrap(), peer)
            .unwrap();

        let (mut stream, _) = listener.accept().unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut query_wire = vec![0; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut query_wire).unwrap();
        observed
            .send((origin.clone(), std::time::Instant::now()))
            .unwrap();
        if stall_after_query {
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte);
            return;
        }

        let query = Message::parse(&query_wire).unwrap();
        let mut response = Message::default();
        response.header.id = query.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.questions = query.questions;
        response.answers = zone.axfr_records();
        let response_wire = response.try_encode().unwrap();
        stream
            .write_all(&(response_wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&response_wire).unwrap();
    });
    (address, server)
}

const PRIMARY: &str = "192.0.2.53:53";

fn zone_name(origin: &str) -> Name {
    Name::from_str(origin).unwrap()
}

fn catalog_member(origin: &str) -> Arc<XferEntry> {
    Arc::new(XferEntry {
        role: XferRole::Member(zone_name("catalog.test")),
        ..zone_entry(origin, PRIMARY.parse().unwrap())
    })
}

fn origin_of(job: Option<SecondaryRefreshJob>) -> Option<String> {
    job.map(|job| job.entry.name.to_ascii_lower())
}

#[test]
fn due_zones_leave_in_check_order_once_until_their_job_returns() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("late.test"), 300, 0);
    schedule.add(catalog_member("early.test"), 100, 0);
    schedule.add(catalog_member("tie.test"), 100, 0);

    assert_eq!(
        origin_of(schedule.pop_due(99)),
        None,
        "확인 시각 전에는 꺼내지 않습니다"
    );
    let early = schedule.pop_due(100).unwrap();
    assert_eq!(early.entry.name.to_ascii_lower(), "early.test");
    assert_eq!(
        origin_of(schedule.pop_due(100)).as_deref(),
        Some("tie.test"),
        "확인 시각이 같으면 먼저 더한 영역이 먼저 나옵니다"
    );
    assert_eq!(
        origin_of(schedule.pop_due(1_000)).as_deref(),
        Some("late.test")
    );
    assert_eq!(
        origin_of(schedule.pop_due(1_000)),
        None,
        "작업이 나가 있는 영역은 다시 꺼내지 않습니다"
    );

    schedule.finish(&early, 1_000, true, 60);
    assert_eq!(origin_of(schedule.pop_due(1_059)), None);
    assert_eq!(
        origin_of(schedule.pop_due(1_060)).as_deref(),
        Some("early.test"),
        "작업이 돌아오면 다음 확인 시각에 다시 나옵니다"
    );
}

#[test]
fn notify_moves_a_zone_ahead_in_every_stage() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("queued.test"), 0, 0);
    schedule.add(catalog_member("notified.test"), 0, 0);
    schedule.add(catalog_member("probed.test"), 5, 0);
    schedule.add(catalog_member("idle.test"), 86_400, 0);
    for _ in 0..2 {
        let job = schedule.pop_due(0).unwrap();
        schedule.wait(job, 2);
    }
    assert!(
        schedule.pop_waiting(false).is_none(),
        "일반 차선의 전송은 우선 차선에 남겨 둔 자리를 쓰지 않습니다"
    );

    schedule.kick(&zone_name("notified.test"), 10);
    let (notified, _) = schedule
        .pop_waiting(false)
        .expect("NOTIFY를 받은 전송은 우선 차선으로 옮겨 갑니다");
    assert!(notified.entry.name == zone_name("notified.test") && notified.priority);
    assert_eq!(
        origin_of(schedule.pop_waiting(true).map(|(job, _)| job)).as_deref(),
        Some("queued.test")
    );

    let probed = schedule.pop_due(10).unwrap();
    assert!(!schedule.goes_first(&probed));
    schedule.kick(&zone_name("probed.test"), 10);
    assert!(
        schedule.goes_first(&probed),
        "질의 중에 NOTIFY를 받은 영역은 그 작업부터 앞서 갑니다"
    );
    schedule.wait(probed, 3);
    assert_eq!(
        origin_of(schedule.pop_waiting(false).map(|(job, _)| job)).as_deref(),
        Some("probed.test")
    );

    schedule.kick(&zone_name("idle.test"), 10);
    let idle = schedule
        .pop_due(10)
        .expect("다음 확인을 기다리던 영역도 NOTIFY를 받으면 바로 확인합니다");
    assert!(idle.entry.name == zone_name("idle.test") && idle.priority);

    schedule.kick(&zone_name("idle.test"), 20);
    schedule.finish(&idle, 30, true, 3_600);
    let again = schedule
        .pop_due(30)
        .expect("작업이 나가 있는 동안 NOTIFY를 받은 영역은 작업이 돌아오자마자 다시 확인합니다");
    assert!(again.entry.name == zone_name("idle.test") && again.priority);
    schedule.finish(&again, 40, true, 3_600);
    assert!(
        schedule.pop_due(3_639).is_none(),
        "다시 확인한 뒤에는 평소 주기로 돌아갑니다"
    );
}

#[test]
fn a_member_that_left_and_came_back_is_not_bound_by_its_old_job() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("out.test"), 0, 0);
    schedule.add(catalog_member("queued.test"), 0, 0);
    schedule.add(catalog_member("waits.test"), 0, 0);
    schedule.add(catalog_member("idle.test"), 100, 0);
    schedule.add(catalog_member("stays.test"), 500, 0);
    let out = schedule.pop_due(0).unwrap();
    for _ in 0..2 {
        let job = schedule.pop_due(0).unwrap();
        schedule.wait(job, 2);
    }

    let mut staying = [zone_name("stays.test"), zone_name("waits.test")];
    staying.sort();
    let gone = schedule.remove_members(&zone_name("catalog.test"), &staying);
    assert_eq!(gone.len(), 3, "목록에 남은 구성원만 그대로 둡니다");
    assert_eq!(
        origin_of(schedule.pop_waiting(true).map(|(job, _)| job)).as_deref(),
        Some("waits.test"),
        "빠진 구성원의 전송은 대기열에서도 빠집니다"
    );
    assert_eq!(
        origin_of(schedule.pop_due(u64::MAX)).as_deref(),
        Some("stays.test"),
        "빠진 구성원은 확인 일정에서도 빠집니다"
    );

    schedule.add(catalog_member("out.test"), 100, 0);
    assert!(
        !schedule.is_current(&out),
        "다시 들어온 구성원은 빠지기 전에 만든 작업을 받지 않습니다"
    );
    schedule.finish(&out, 0, true, 0);
    assert_eq!(
        origin_of(schedule.pop_due(99)),
        None,
        "옛 작업이 새 항목의 일정을 바꾸면 안 됩니다"
    );
    assert_eq!(
        origin_of(schedule.pop_due(100)).as_deref(),
        Some("out.test")
    );
}

fn catalog_entry(origin: &str, primary: std::net::SocketAddr) -> XferEntry {
    XferEntry {
        role: XferRole::Catalog,
        ..zone_entry(origin, primary)
    }
}

/// A refresh task the test drives by hand.
fn refresh_for(
    entries: Vec<XferEntry>,
    zones: onetdns_authority::ZoneStore,
    timeout: Duration,
) -> Refresh {
    Refresh::new(
        entries,
        ZonemdPolicy::of(&Config::default()),
        Vec::new(),
        Arc::new(SnapshotCell::from_pointee(zones)),
        ZoneJournals::default(),
        NotifySender::disabled(),
        timeout,
    )
    .unwrap()
}

/// The zone's next job, taken out as the task takes it.
fn take(refresh: &mut Refresh, origin: &str) -> SecondaryRefreshJob {
    refresh.schedule.kick(&zone_name(origin), 0);
    let job = refresh.schedule.pop_due(0).unwrap();
    assert_eq!(job.entry.name, zone_name(origin));
    job
}

/// One refresh of `origin` that ends in `result`, as the task runs it.
fn refreshed(refresh: &mut Refresh, origin: &str, result: Result<SecondaryXferOutcome, String>) {
    let mut job = take(refresh, origin);
    refresh.sync(&mut job, &refresh.store.load());
    refresh.complete(job, result);
}

fn catalog_refreshed(refresh: &mut Refresh, catalog: &str, serial: u32, members: &[&str]) {
    let mut members: Vec<Name> = members.iter().map(|member| zone_name(member)).collect();
    members.sort();
    members.dedup();
    refreshed(
        refresh,
        catalog,
        Ok(SecondaryXferOutcome::Catalog { serial, members }),
    );
}

/// Polls the admitted transfers until `count` of them are received.
fn receive(refresh: &mut Refresh, count: usize) {
    let limit = std::time::Instant::now() + Duration::from_secs(5);
    while refresh.prepared.len() < count {
        assert!(
            std::time::Instant::now() < limit,
            "전송이 끝나지 않았습니다"
        );
        let mut done = Vec::new();
        refresh.collect_admissions(&mut done);
        assert!(done.is_empty());
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn soa_zone(origin: &str, serial: u32, [refresh, retry, expire]: [u32; 3]) -> Zone {
    onetdns_authority::parse_zone(
        &format!(
            "$ORIGIN {origin}.\n@ IN SOA ns admin {serial} {refresh} {retry} {expire} 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
        ),
        origin,
    )
    .unwrap()
}

#[test]
fn a_zone_not_held_yet_is_asked_first() {
    let (_listener, _udp, primary) = tcp_udp_test_listeners();
    let mut zones = onetdns_authority::ZoneStore::new();
    zones.add(soa_zone("held.test", 7, [900, 120, 604_800]));
    let mut refresh = refresh_for(
        vec![
            zone_entry("held.test", primary),
            zone_entry("new.test", primary),
        ],
        zones,
        Duration::ZERO,
    );
    let mut done = Vec::new();
    refresh.start_due_probes(&mut done);
    assert!(done.is_empty());
    let mut asked: Vec<_> = refresh
        .prober
        .poll(&[])
        .into_iter()
        .map(|probe| {
            let job = probe.job;
            (
                job.entry.name.to_ascii_lower(),
                job.current_serial,
                job.refresh,
                job.priority,
            )
        })
        .collect();
    asked.sort();
    assert_eq!(
        asked,
        [
            ("held.test".to_string(), Some(7), 900, false),
            ("new.test".to_string(), None, 300, true)
        ],
        "받아 둔 영역은 그 SOA로 묻고, 아직 받지 못한 영역은 우선 차선으로 묻습니다"
    );
}

#[test]
fn background_transfers_leave_the_last_connection_to_the_priority_lane() {
    let (_listener, _udp, primary) = tcp_udp_test_listeners();
    let mut refresh = refresh_for(
        vec![catalog_entry("catalog.test", primary)],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(60),
    );
    let members: Vec<String> = (0..SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT)
        .map(|index| format!("m{index:02}.test"))
        .collect();
    let members: Vec<&str> = members.iter().map(String::as_str).collect();
    catalog_refreshed(&mut refresh, "catalog.test", 1, &members);
    let now = unix_now();
    while let Some(job) = refresh.schedule.pop_due(now) {
        refresh.schedule.wait(job, 1);
    }

    let load = |refresh: &Refresh| (refresh.admission.len(), refresh.schedule.waiting.len());
    refresh.admit_waiting();
    assert_eq!(
        load(&refresh),
        (SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT - 1, 1),
        "일반 차선의 전송은 마지막 연결 하나를 우선 차선에 남겨 둡니다"
    );
    refresh
        .schedule
        .kick(&zone_name(members[members.len() - 1]), now);
    refresh.admit_waiting();
    assert_eq!(
        load(&refresh),
        (SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT, 0),
        "NOTIFY를 받은 전송은 남겨 둔 연결로 바로 시작합니다"
    );
}

#[test]
fn members_that_leave_take_their_queries_and_transfers_with_them() {
    let (_listener, _udp, silent) = tcp_udp_test_listeners();
    let (serving, server) = axfr_test_server(true, false);
    let mut refresh = refresh_for(
        vec![
            catalog_entry("silent.catalog.test", silent),
            catalog_entry("serving.catalog.test", serving),
        ],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(60),
    );
    let members = ["asked.test", "fetched.test"];
    catalog_refreshed(&mut refresh, "silent.catalog.test", 1, &members);
    catalog_refreshed(&mut refresh, "serving.catalog.test", 1, &["received.test"]);

    let asked = take(&mut refresh, "asked.test");
    assert!(refresh.prober.start(asked, &[], refresh.timeout).is_ok());
    for origin in ["fetched.test", "received.test"] {
        let job = take(&mut refresh, origin);
        refresh.schedule.wait(job, 1);
    }
    refresh.admit_waiting();
    receive(&mut refresh, 1);
    server.join().unwrap();
    let in_flight = |refresh: &Refresh| {
        (
            refresh.prober.len(),
            refresh.admission.len(),
            refresh.prepared.len(),
        )
    };
    assert_eq!(in_flight(&refresh), (1, 1, 1));

    catalog_refreshed(&mut refresh, "silent.catalog.test", 2, &[]);
    catalog_refreshed(&mut refresh, "serving.catalog.test", 2, &[]);
    assert_eq!(
        in_flight(&refresh),
        (0, 0, 0),
        "카탈로그에서 빠진 영역의 SOA 질의와 전송은 그 자리에서 정리합니다"
    );
}

#[test]
fn a_transfer_overtaken_by_a_newer_zone_is_not_parsed() {
    let (primary, server) = axfr_test_server(true, false);
    let mut refresh = refresh_for(
        vec![zone_entry("raced.test", primary)],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(60),
    );
    let job = take(&mut refresh, "raced.test");
    refresh.schedule.wait(job, 1);
    refresh.admit_waiting();
    receive(&mut refresh, 1);
    server.join().unwrap();

    let newer = soa_zone("raced.test", 5, [300, 60, 86_400]);
    swap_zone(&refresh.store, &mut refresh.journal.lock_recover(), newer);
    refresh.start_parsers();
    assert!(
        refresh.active.is_empty() && refresh.prepared.is_empty(),
        "받는 사이에 더 새 영역이 들어오면 받은 전송을 풀지 않습니다"
    );
    let name = onetdns_proto::Name::from_str("raced.test").unwrap();
    assert_eq!(
        refresh.store.load().zone_exact(&name).unwrap().soa().serial,
        5
    );
}

#[test]
fn a_held_zone_expires_after_expire_seconds_without_a_successful_refresh() {
    let mut zones = onetdns_authority::ZoneStore::new();
    zones.add(soa_zone("expiring.test", 1, [300, 60, 600]));
    let mut refresh = refresh_for(
        vec![zone_entry("expiring.test", PRIMARY.parse().unwrap())],
        zones,
        Duration::from_secs(1),
    );
    let name = onetdns_proto::Name::from_str("expiring.test").unwrap();
    let served = |refresh: &Refresh| refresh.store.load().zone_exact(&name).is_some();
    let refused = || Err("refused".to_string());
    let long_ago = |refresh: &mut Refresh| {
        refresh
            .schedule
            .zones
            .get_mut(&zone_name("expiring.test"))
            .unwrap()
            .last_ok = 0;
    };

    long_ago(&mut refresh);
    refreshed(
        &mut refresh,
        "expiring.test",
        Ok(SecondaryXferOutcome::UpToDate),
    );
    refreshed(&mut refresh, "expiring.test", refused());
    assert!(
        served(&refresh),
        "expire 는 마지막으로 성공한 갱신 시각부터 셉니다"
    );

    long_ago(&mut refresh);
    refreshed(&mut refresh, "expiring.test", refused());
    assert!(
        !served(&refresh),
        "성공한 갱신 없이 expire 가 지나면 그 영역에 더는 답하지 않습니다"
    );
}

#[test]
fn catalog_configures_and_removes_only_its_own_members() {
    let primary = PRIMARY.parse().unwrap();
    let zone = |origin: &str| soa_zone(origin, 1, [300, 60, 86_400]);
    // A transferred secondary and a primary zone; neither came from a catalog.
    let mut zones = onetdns_authority::ZoneStore::new();
    zones.add(zone("static.test"));
    zones.add(zone("local.test"));
    let mut refresh = refresh_for(
        vec![
            zone_entry("static.test", primary),
            catalog_entry("a.catalog.test", primary),
            catalog_entry("b.catalog.test", primary),
        ],
        zones,
        Duration::from_secs(1),
    );
    let store = refresh.store.clone();
    let origins = |refresh: &Refresh| {
        let mut origins: Vec<String> = refresh
            .schedule
            .zones
            .keys()
            .map(Name::to_ascii_lower)
            .collect();
        origins.sort();
        origins
    };
    let served = |origin: &str| {
        store
            .load()
            .zone_exact(&onetdns_proto::Name::from_str(origin).unwrap())
            .is_some()
    };

    let listed = ["local.test", "own.test", "shared.test", "static.test"];
    catalog_refreshed(&mut refresh, "a.catalog.test", 1, &listed);
    catalog_refreshed(&mut refresh, "b.catalog.test", 1, &["shared.test"]);
    assert_eq!(
        origins(&refresh),
        [
            "a.catalog.test",
            "b.catalog.test",
            "own.test",
            "shared.test",
            "static.test"
        ],
        "이미 있는 영역과 이름이 겹치는 구성원은 무시합니다(RFC 9432)"
    );
    for origin in ["own.test", "shared.test"] {
        swap_zone(&store, &mut refresh.journal.lock_recover(), zone(origin));
    }
    let before = origins(&refresh);
    let own = take(&mut refresh, "own.test");
    catalog_refreshed(&mut refresh, "a.catalog.test", 2, &listed);
    assert_eq!(
        origins(&refresh),
        before,
        "같은 구성원을 다시 받아도 항목은 그대로입니다"
    );
    assert!(
        refresh.schedule.is_current(&own),
        "목록에 남은 구성원은 하던 작업을 그대로 이어 갑니다"
    );

    catalog_refreshed(&mut refresh, "b.catalog.test", 2, &[]);
    assert!(
        served("shared.test") && origins(&refresh).contains(&"shared.test".to_string()),
        "다른 카탈로그가 설정한 영역은 이 카탈로그에서 빠져도 남아야 합니다(RFC 9432)"
    );

    catalog_refreshed(&mut refresh, "a.catalog.test", 3, &[]);
    assert_eq!(
        origins(&refresh),
        ["a.catalog.test", "b.catalog.test", "static.test"],
        "카탈로그가 설정한 영역만 카탈로그와 함께 빠집니다"
    );
    assert!(
        served("static.test") && served("local.test"),
        "다른 곳에서 설정한 영역은 카탈로그에서 빠져도 지우지 않습니다(RFC 9432)"
    );
    assert!(!served("own.test") && !served("shared.test"));
    let late = SecondaryXferOutcome::Zone(Box::new(zone("own.test")), SecondaryXferKind::Axfr);
    refresh.complete(own, Ok(late));
    assert!(
        !served("own.test"),
        "빠진 구성원의 작업이 늦게 돌아와도 그 영역을 다시 들이지 않습니다"
    );

    let mut catalog = take(&mut refresh, "a.catalog.test");
    refresh.sync(&mut catalog, &store.load());
    assert_eq!(
        catalog.current_serial,
        Some(3),
        "카탈로그의 새 serial은 마지막으로 받은 serial과 비교합니다"
    );
}
