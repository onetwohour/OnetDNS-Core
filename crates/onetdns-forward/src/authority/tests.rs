use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use onetdns_proto::{Name, RData};

use crate::testing::{answer_for, query};

#[test]
/// Lowercasing would remove the spoofing defense.
fn case_sensitive_authority_queries_do_not_collapse_or_rewrite_questions() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    let exchanges = Arc::new(AtomicUsize::new(0));
    let server_exchanges = exchanges.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let Ok(request) = Message::parse(&buf[..n]) else {
                continue;
            };
            server_exchanges.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            let response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 54));
            let _ = socket.send_to(&response.try_encode().unwrap(), from);
        }
    });

    let start = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for (id, name) in [(0x3001, "MiXeD.Example"), (0x3002, "mIxEd.Example")] {
        let start = start.clone();
        handles.push(std::thread::spawn(move || {
            let request = query(name);
            let mut request = request;
            request.header.id = id;
            start.wait();
            (
                request.clone(),
                query_server_case_sensitive(server, &request, Duration::from_secs(2)).unwrap(),
            )
        }));
    }

    start.wait();
    let pairs = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(exchanges.load(Ordering::SeqCst), 2);
    for (request, response) in pairs {
        assert_eq!(
            request.questions[0].name.labels(),
            response.questions[0].name.labels()
        );
    }
}

#[test]
fn case_sensitive_authority_query_rejects_case_mismatch() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        if let Ok((n, from)) = socket.recv_from(&mut buf) {
            let request = Message::parse(&buf[..n]).unwrap();
            let mut response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 55));
            response.questions[0].name =
                Name::from_str(&response.questions[0].name.to_ascii_lower()).unwrap();
            let _ = socket.send_to(&response.try_encode().unwrap(), from);
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    let request = query("MiXeD.Example");
    assert!(matches!(
        query_server_case_sensitive(server, &request, Duration::from_secs(1)),
        Err(ForwardError::BadResponse)
    ));
}

#[test]
fn case_sensitive_authority_query_ignores_mismatch_before_valid_response() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, from) = socket.recv_from(&mut buf).unwrap();
        let request = Message::parse(&buf[..n]).unwrap();
        let mut mismatch = answer_for(&request, Ipv4Addr::new(198, 51, 100, 56));
        mismatch.questions[0].name =
            Name::from_str(&mismatch.questions[0].name.to_ascii_lower()).unwrap();
        socket
            .send_to(&mismatch.try_encode().unwrap(), from)
            .unwrap();
        std::thread::sleep(Duration::from_millis(10));
        socket
            .send_to(
                &answer_for(&request, Ipv4Addr::new(198, 51, 100, 57))
                    .try_encode()
                    .unwrap(),
                from,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });

    let request = query("MiXeD.Example");
    let response = query_server_case_sensitive(server, &request, Duration::from_secs(1)).unwrap();
    assert_eq!(
        response.questions[0].name.labels(),
        request.questions[0].name.labels()
    );
    assert!(matches!(
        &response.answers[0].rdata,
        RData::A(ip) if *ip == Ipv4Addr::new(198, 51, 100, 57)
    ));
    worker.join().unwrap();
}

#[test]
fn case_merged_authority_queries_collapse_across_case_and_keep_caller_case() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    let exchanges = Arc::new(AtomicUsize::new(0));
    let server_exchanges = exchanges.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let Ok(request) = Message::parse(&buf[..n]) else {
                continue;
            };
            server_exchanges.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            let response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 58));
            let _ = socket.send_to(&response.try_encode().unwrap(), from);
        }
    });

    let start = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for (id, name) in [(0x4001u16, "MiXeD.Example"), (0x4002, "mIxEd.Example")] {
        let start = start.clone();
        handles.push(std::thread::spawn(move || {
            let mut request = query(name);
            request.header.id = id;
            start.wait();
            (
                request.clone(),
                query_server_case_merged(server, &request, Duration::from_secs(2)).unwrap(),
            )
        }));
    }
    start.wait();
    let pairs: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();

    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    for (request, response) in pairs {
        assert_eq!(request.header.id, response.header.id);
        assert_eq!(
            request.questions[0].name.labels(),
            response.questions[0].name.labels()
        );
    }
}

#[test]
fn case_merged_authority_query_ignores_forged_lowercase_echo() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, from) = socket.recv_from(&mut buf).unwrap();
        let request = Message::parse(&buf[..n]).unwrap();
        let mut forged = answer_for(&request, Ipv4Addr::new(198, 51, 100, 59));
        forged.questions[0].name =
            Name::from_str(&forged.questions[0].name.to_ascii_lower()).unwrap();
        socket.send_to(&forged.try_encode().unwrap(), from).unwrap();
        std::thread::sleep(Duration::from_millis(10));
        socket
            .send_to(
                &answer_for(&request, Ipv4Addr::new(198, 51, 100, 60))
                    .try_encode()
                    .unwrap(),
                from,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });

    let request = query("MiXeD.Example");
    let response = query_server_case_merged(server, &request, Duration::from_secs(1)).unwrap();

    assert!(matches!(
        &response.answers[0].rdata,
        RData::A(ip) if *ip == Ipv4Addr::new(198, 51, 100, 60)
    ));
    worker.join().unwrap();
}
