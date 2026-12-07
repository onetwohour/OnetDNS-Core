use super::*;
use crate::secondary::admission::{XfrBufferBudget, SECONDARY_XFR_FRAME_OVERHEAD_BYTES};
use crate::secondary::ixfr::build_ixfr_query;
use crate::secondary::xfr::encode_xfr_request;
use crate::testing::tcp_udp_test_listeners;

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
    let entry = XferEntry {
        origin: origin.to_ascii_lower(),
        file: None,
        primary: address.ip(),
        port: address.port(),
        tsig_key: None,
        role: XferRole::Zone,
    };
    let job = SecondaryRefreshJob {
        entry,
        current_serial: None,
        had_zone: false,
        last_ok: unix_now(),
        refresh: 300,
        retry: 60,
        expire: 86_400,
        priority: true,
        force_axfr: false,
    };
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
    let entry = XferEntry {
        origin: "ix-notimp.test".to_string(),
        file: None,
        primary: address.ip(),
        port: address.port(),
        tsig_key: None,
        role: XferRole::Zone,
    };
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
        config,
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
    kick.push("fast-secondary.test".to_string());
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
        config,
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
    kick.push(origin.to_string());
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
        config,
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
    kick.push(fast_origin.to_string());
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
        config,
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
        config,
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
    kick.push(fast_origin.to_string());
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

#[test]
fn catalog_configures_and_removes_only_its_own_members() {
    let entry = |origin: &str, role: XferRole| XferEntry {
        origin: origin.to_string(),
        file: None,
        primary: "192.0.2.53".parse().unwrap(),
        port: 53,
        tsig_key: None,
        role,
    };
    let configured = entry("static.test", XferRole::Zone);
    let catalog_a = entry("a.catalog.test", XferRole::Catalog);
    let catalog_b = entry("b.catalog.test", XferRole::Catalog);
    let mut entries = vec![configured, catalog_a.clone(), catalog_b.clone()];
    let zone = |origin: &str| {
        onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
            ),
            origin,
        )
        .unwrap()
    };
    // A transferred secondary and a primary zone; neither came from a catalog.
    let mut zones = onetdns_authority::ZoneStore::new();
    zones.add(zone("static.test"));
    zones.add(zone("local.test"));
    let store = onetdns_core::SnapshotCell::from_pointee(zones);
    let journal = ZoneJournals::default();
    let config = Config::default();
    let (mut sched, mut cat_state, mut ready) = Default::default();
    let (mut xfr_origins, mut urgent) = Default::default();
    let mut apply =
        |entries: &mut Vec<XferEntry>, catalog: &XferEntry, serial, members: &[&str]| {
            let job = SecondaryRefreshJob {
                entry: catalog.clone(),
                current_serial: None,
                had_zone: false,
                last_ok: unix_now(),
                refresh: 300,
                retry: 60,
                expire: 86_400,
                priority: false,
                force_axfr: false,
            };
            let members = members.iter().map(|member| member.to_string()).collect();
            complete_secondary_refresh(
                job,
                Ok(SecondaryXferOutcome::Catalog { serial, members }),
                entries,
                &mut sched,
                &mut cat_state,
                &mut ready,
                &mut xfr_origins,
                &mut urgent,
                &store,
                &journal,
                &NotifySender::disabled(),
                &config,
            );
        };
    let origins = |entries: &[XferEntry]| {
        let mut origins: Vec<String> = entries.iter().map(|entry| entry.origin.clone()).collect();
        origins.sort();
        origins
    };
    let served = |origin: &str| {
        store
            .load()
            .zone_exact(&onetdns_proto::Name::from_str(origin).unwrap())
            .is_some()
    };

    apply(
        &mut entries,
        &catalog_a,
        1,
        &["local.test", "own.test", "shared.test", "static.test"],
    );
    apply(&mut entries, &catalog_b, 1, &["shared.test"]);
    assert_eq!(
        origins(&entries),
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
        swap_zone(&store, &mut journal.lock_recover(), zone(origin));
    }
    let before = origins(&entries);
    apply(
        &mut entries,
        &catalog_a,
        2,
        &["local.test", "own.test", "shared.test", "static.test"],
    );
    assert_eq!(
        origins(&entries),
        before,
        "같은 구성원을 다시 받아도 항목은 그대로입니다"
    );

    apply(&mut entries, &catalog_b, 2, &[]);
    assert!(
        served("shared.test") && origins(&entries).contains(&"shared.test".to_string()),
        "다른 카탈로그가 설정한 영역은 이 카탈로그에서 빠져도 남아야 합니다(RFC 9432)"
    );

    apply(&mut entries, &catalog_a, 3, &[]);
    assert_eq!(
        origins(&entries),
        ["a.catalog.test", "b.catalog.test", "static.test"],
        "카탈로그가 설정한 영역만 카탈로그와 함께 빠집니다"
    );
    assert!(
        served("static.test") && served("local.test"),
        "다른 곳에서 설정한 영역은 카탈로그에서 빠져도 지우지 않습니다(RFC 9432)"
    );
    assert!(!served("own.test") && !served("shared.test"));
}
