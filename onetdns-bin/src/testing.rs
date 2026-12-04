//! Sockets and servers that the tests of several modules share.

use std::time::Duration;

/// A TCP/UDP socket pair on one port. A port free for TCP may still fail for UDP: in use by
/// someone else, or on Windows a permission error inside a Hyper-V reserved range; either way
/// the next number is tried. Mismatched TCP sockets are held until success, or the OS would
/// hand out the same number again. Ephemeral ports come in order and reserved ranges are
/// contiguous, so the attempts must outnumber the longest range.
pub(crate) fn tcp_udp_test_listeners() -> (
    std::net::TcpListener,
    std::net::UdpSocket,
    std::net::SocketAddr,
) {
    use std::io::ErrorKind;

    // Enough attempts to walk past a contiguous reserved range.
    const ATTEMPTS: usize = 512;

    let mut taken = Vec::new();
    for _ in 0..ATTEMPTS {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        match std::net::UdpSocket::bind(address) {
            Ok(udp) => return (listener, udp, address),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                ) =>
            {
                taken.push(listener)
            }
            Err(error) => panic!("TCP와 함께 쓸 UDP 소켓을 열지 못했습니다: {error}"),
        }
    }
    panic!("TCP와 UDP가 함께 빈 테스트용 포트를 찾지 못했습니다");
}

pub(crate) fn secondary_xfr_admission_test_server(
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
        soa_response
            .answers
            .push(zone.axfr_records_iter().next().unwrap());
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
