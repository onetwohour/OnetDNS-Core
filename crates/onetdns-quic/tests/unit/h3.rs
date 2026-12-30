use super::*;
use crate::h3::testing::{h3_pair, pump_h3};

#[test]
fn stream_processing_failures_close_with_matching_codes() {
    for (error, expected) in [
        (QuicError::StreamLimit, H3Error::Internal),
        (H3Error::FrameError.into(), H3Error::FrameError),
    ] {
        let (mut client, mut server) = h3_pair();
        pump_h3(&mut client, &mut server);
        assert_eq!(
            close_on_stream_error(server.conn_mut(), error),
            expected.into()
        );
        while let Some(dg) = server.take_datagram() {
            client.conn_mut().recv_copy(&dg).unwrap();
        }
        assert_eq!(
            client.conn_mut().peer_close().map(|close| close.error_code),
            Some(expected.code())
        );
    }
}
