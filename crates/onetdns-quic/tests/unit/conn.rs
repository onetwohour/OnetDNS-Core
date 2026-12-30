use super::*;
use crate::conn::testing::{client_cfg, server_cfg};

#[test]
fn constructors_reject_unsupported_connection_id_lengths() {
    for id in [&[][..], &[0; 21]] {
        let client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            id,
            b"CLIENTID",
            TransportParams::server_defaults(),
        );
        assert!(matches!(client, Err(QuicError::Frame)));

        let server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            id,
            TransportParams::server_defaults(),
        );
        assert!(server.is_closed());
    }
}
