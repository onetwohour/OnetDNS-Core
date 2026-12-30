use super::*;
use crate::conn::testing::{client_cfg, server_cfg};
use crate::params::TransportParams;

#[test]
/// Closing would give a probing signal.
fn reports_long_packet_protection_drop_without_closing_connection() {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .expect("client");
    let mut datagram = client.take_datagram().expect("initial datagram");
    *datagram.last_mut().expect("protected payload") ^= 1;

    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    server.recv_copy(&datagram).expect("silent packet drop");

    assert_eq!(
        server.take_diagnostic(),
        Some(QuicDiagnostic::LongPacketProtection)
    );
    assert_eq!(
        server.take_diagnostic(),
        None,
        "diagnostic is consumed once"
    );
    assert!(
        !server.is_closed(),
        "invalid packet must not close connection"
    );
}

#[test]
fn reports_rejected_peer_transport_parameters() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams {
            stateless_reset_token: Some([7; 16]),
            ..TransportParams::server_defaults()
        },
    )
    .expect("client");
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).expect("a refused handshake");
    }

    assert!(server.is_closed());
    assert_eq!(
        server.take_diagnostic(),
        Some(QuicDiagnostic::TransportParameters)
    );
    assert_eq!(
        server.take_diagnostic(),
        None,
        "diagnostic is consumed once"
    );
}
