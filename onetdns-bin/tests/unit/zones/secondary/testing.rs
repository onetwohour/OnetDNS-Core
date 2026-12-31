use std::sync::Arc;
use std::time::Duration;

use onetdns_core::test_sockets::deadline_accept;

use crate::zones::secondary::admission::SecondaryXfrAdmission;
use crate::zones::secondary::axfr::axfr_fetch_prepared;
use crate::zones::secondary::xfr::PreparedXfrIo;
use crate::zones::secondary::{SecondaryRefreshJob, XferEntry, XferRole};

pub(super) fn zone_name(origin: &str) -> onetdns_proto::Name {
    onetdns_proto::Name::from_str(origin).unwrap()
}

pub(super) fn zone_entry(origin: &str, primary: std::net::SocketAddr) -> XferEntry {
    configured_entry(origin, primary, XferRole::Zone)
}

pub(super) fn catalog_entry(origin: &str, primary: std::net::SocketAddr) -> XferEntry {
    configured_entry(origin, primary, XferRole::Catalog)
}

fn configured_entry(origin: &str, primary: std::net::SocketAddr, role: XferRole) -> XferEntry {
    let config = onetdns_config::SecondaryZone {
        origin: origin.to_string(),
        file: None,
        primary: Some(primary.ip()),
        primary_port: Some(primary.port()),
        tsig_key: None,
    };
    XferEntry::from_cfg(&config, role).unwrap()
}

pub(super) fn admitted_xfr(
    address: std::net::SocketAddr,
    origin: &str,
    current: Option<onetdns_authority::Zone>,
    timeout: Duration,
) -> Result<PreparedXfrIo, String> {
    received(started_xfr(address, origin, current, timeout)?)
}

pub(super) fn started_xfr(
    address: std::net::SocketAddr,
    origin: &str,
    current: Option<onetdns_authority::Zone>,
    timeout: Duration,
) -> Result<SecondaryXfrAdmission, String> {
    let mut admission = SecondaryXfrAdmission::default();
    let job = SecondaryRefreshJob::new(Arc::new(zone_entry(origin, address)), true);
    admission
        .start(job, Some(1), current, &Default::default(), timeout)
        .map_err(|error| error.1.clone())?;
    Ok(admission)
}

pub(super) fn received(mut admission: SecondaryXfrAdmission) -> Result<PreparedXfrIo, String> {
    let limit = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (mut ready, failed) = admission.poll();
        if let Some((_, error)) = failed.into_iter().next() {
            return Err(error);
        }
        if let Some(ready) = ready.pop() {
            return Ok(ready.io);
        }
        assert!(
            std::time::Instant::now() < limit,
            "전송이 끝나지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub(super) fn xfr_record_server(
    records: Vec<onetdns_proto::Record>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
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
        stream.write_all(&wire).unwrap();
    });
    (address, server)
}

pub(super) fn axfr_fetch(
    address: std::net::SocketAddr,
    origin: &onetdns_proto::Name,
    timeout: Duration,
) -> Result<Vec<onetdns_proto::Record>, String> {
    let io = admitted_xfr(address, &origin.to_ascii_lower(), None, timeout)?;
    Ok(axfr_fetch_prepared(origin, None, io)?.into_records())
}

/// The client giving up first resets this end, so socket errors are not failures.
pub(super) fn axfr_test_server(
    complete: bool,
    slow: bool,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let _ = (|| -> std::io::Result<()> {
            let mut stream = deadline_accept(&listener);
            let mut length = [0u8; 2];
            stream.read_exact(&mut length)?;
            let mut request_wire = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut request_wire)?;
            let request = onetdns_proto::Message::parse(&request_wire).unwrap();
            let origin = request.questions[0].name.clone();
            let mut response = onetdns_proto::Message::default();
            response.header.id = request.header.id;
            response.header.response = true;
            response.header.authoritative = true;
            response.questions = request.questions;
            let version = onetdns_proto::Record::new(
                onetdns_proto::Name::from_str(&format!("version.{}", origin.to_ascii_lower()))
                    .unwrap(),
                0,
                onetdns_proto::RData::Txt(vec![b"2".to_vec()]),
            );
            let soa = onetdns_proto::Record::new(
                origin,
                60,
                onetdns_proto::RData::soa(onetdns_proto::Soa {
                    mname: onetdns_proto::Name::from_str("ns1.example.test").unwrap(),
                    rname: onetdns_proto::Name::from_str("hostmaster.example.test").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 60,
                }),
            );
            response.answers.push(soa.clone());
            response.answers.push(version);
            if complete {
                response.answers.push(soa);
            }
            let wire = response.try_encode().unwrap();
            stream.write_all(&(wire.len() as u16).to_be_bytes())?;
            if slow {
                for byte in wire {
                    if stream.write_all(&[byte]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
            } else {
                stream.write_all(&wire)?;
            }
            Ok(())
        })();
    });
    (address, server)
}

pub(super) fn soa_query(
    primary: &std::net::UdpSocket,
) -> (onetdns_proto::Message, std::net::SocketAddr) {
    let mut wire = [0u8; 4096];
    let (length, peer) = primary.recv_from(&mut wire).unwrap();
    (
        onetdns_proto::Message::parse(&wire[..length]).unwrap(),
        peer,
    )
}

pub(super) fn answer_soa(
    primary: &std::net::UdpSocket,
    query: onetdns_proto::Message,
    peer: std::net::SocketAddr,
) {
    use onetdns_proto::{Message, RData, Record, Soa};

    let mut response = Message::default();
    response.header.id = query.header.id;
    response.header.response = true;
    response.header.authoritative = true;
    response.answers.push(Record::new(
        query.questions[0].name.clone(),
        300,
        RData::soa(Soa {
            mname: onetdns_proto::Name::from_str("ns.secondary.test").unwrap(),
            rname: onetdns_proto::Name::from_str("admin.secondary.test").unwrap(),
            serial: 1,
            refresh: 300,
            retry: 60,
            expire: 86_400,
            minimum: 60,
        }),
    ));
    response.questions = query.questions;
    primary
        .send_to(&response.try_encode().unwrap(), peer)
        .unwrap();
}

pub(super) fn soa_test_server(
    count: usize,
    delay: Duration,
    observed: Option<std::sync::mpsc::Sender<std::time::Instant>>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..count {
            let (query, peer) = soa_query(&socket);
            if let Some(observed) = &observed {
                observed.send(std::time::Instant::now()).unwrap();
            }
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            answer_soa(&socket, query, peer);
        }
    });
    (address, server)
}
